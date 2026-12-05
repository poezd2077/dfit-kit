"""Изолированное декодирование и локальная расшифровка. Сетевых источников нет."""
import hashlib
import io
import json
import math
import os
import sys
from pathlib import Path

MAX_SECONDS=300
SAMPLE_RATE=16000
MAX_TEXT=50000


def model_digest(directory):
    root=Path(directory)
    required=['model.bin','config.json','tokenizer.json','preprocessor_config.json']
    vocabulary=sorted(root.glob('vocabulary.*'))
    if not root.is_dir() or not vocabulary or any(not (root/name).is_file() for name in required):
        raise ValueError('model_missing')
    digest=hashlib.sha256()
    for path in [*(root/name for name in required),*vocabulary]:
        digest.update(path.name.encode()+b'\0')
        with path.open('rb') as source:
            for part in iter(lambda:source.read(1024*1024),b''):digest.update(part)
    return digest.hexdigest()


def decode(data,format_name):
    import av
    import numpy as np
    parts=[];samples=0
    with av.open(io.BytesIO(data),format=format_name,mode='r') as container:
        if len(container.streams.audio)!=1 or container.streams.video:
            raise ValueError('invalid_audio')
        container.streams.audio[0].codec_context.thread_count=1
        resampler=av.AudioResampler(format='s16',layout='mono',rate=SAMPLE_RATE)
        def append(frame):
            nonlocal samples
            for output in resampler.resample(frame):
                array=output.to_ndarray().reshape(-1)
                samples+=len(array)
                if samples>MAX_SECONDS*SAMPLE_RATE:raise ValueError('audio_too_long')
                parts.append(array)
        for frame in container.decode(audio=0):append(frame)
        append(None)
    if not samples:raise ValueError('empty_audio')
    return np.concatenate(parts).astype(np.float32)/32768.0


def transcribe(samples,model,language):
    import numpy as np
    duration=len(samples)/SAMPLE_RATE
    if float(np.sqrt(np.mean(samples*samples)))<0.0001:
        return {'duration':duration,'language':language,'text':'','segments':[]}
    segments,_=model.transcribe(samples,language=language,task='transcribe',beam_size=1,
        condition_on_previous_text=False,vad_filter=True,word_timestamps=False)
    result=[];length=0;previous=0.0
    for segment in segments:
        text=segment.text.strip();start=float(segment.start);end=float(segment.end)
        if not text:continue
        length+=len(text)+1
        if not math.isfinite(start+end) or start<previous or end<start or end>duration+0.25 or length>MAX_TEXT or len(result)>=1000:
            raise ValueError('invalid_segments')
        result.append({'start':start,'end':end,'text':text});previous=start
    return {'duration':duration,'language':language,'text':'\n'.join(s['text'] for s in result),'segments':result}


def run(source,options):
    os.environ['HF_HUB_OFFLINE']='1';os.environ['TRANSFORMERS_OFFLINE']='1';os.environ['HF_HUB_DISABLE_TELEMETRY']='1'
    request=json.loads(Path(options).read_text());directory=request['model_dir']
    if request['language'] not in ('ru','kk','en'):raise ValueError('invalid_language')
    if model_digest(directory)!=request['model_digest']:raise ValueError('model_changed')
    samples=decode(Path(source).read_bytes(),request['format'])
    from faster_whisper import WhisperModel
    model=WhisperModel(directory,device='cpu',compute_type='int8',cpu_threads=2,num_workers=1,local_files_only=True)
    if not model.model.is_multilingual:raise ValueError('multilingual_required')
    result=transcribe(samples,model,request['language'])
    if model_digest(directory)!=request['model_digest']:raise ValueError('model_changed')
    return {'success':True,'model_digest':request['model_digest'],'engine':'faster-whisper-1.2.1',**result}

if __name__=='__main__':
    try:reply=run(*sys.argv[1:])
    except Exception as error:
        code=str(error) if isinstance(error,ValueError) and str(error) in ('audio_too_long','empty_audio','invalid_audio','model_changed','invalid_segments','multilingual_required') else 'transcription_failed'
        reply={'success':False,'error':code}
    sys.stdout.write(json.dumps(reply,ensure_ascii=False))
