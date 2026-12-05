import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch
import wave
import audio_engine
import audio_worker
import ocr


def wav(seconds=1,rate=8000):
    out=io.BytesIO()
    with wave.open(out,'wb') as output:
        output.setnchannels(1);output.setsampwidth(1);output.setframerate(rate);output.writeframes(b'\x80'*int(seconds*rate))
    return out.getvalue()

def model_files(root):
    for name in ['model.bin','config.json','tokenizer.json','preprocessor_config.json','vocabulary.json']:(root/name).write_text('{}')

class AudioTests(unittest.TestCase):
    def test_real_decoder_duration_silence_and_rejection(self):
        import numpy as np
        samples=audio_worker.decode(wav(),'wav');self.assertEqual(len(samples),16000)
        model=Mock();result=audio_worker.transcribe(samples,model,'kk');self.assertEqual(result['segments'],[]);model.transcribe.assert_not_called()
        with self.assertRaises(ValueError):audio_worker.decode(wav(300.1),'wav')
        with self.assertRaises(Exception):audio_worker.decode(b'not-wave','wav')
        for mime in ['text/plain','audio/mp4','application/octet-stream']:
            with self.assertRaises(ocr.ApiError):audio_engine.audio_format(wav(),mime)
    def test_segments_and_no_translation(self):
        import numpy as np
        model=Mock();model.transcribe.return_value=(iter([SimpleNamespace(text=' Мәтін ',start=0.0,end=1.0)]),None)
        result=audio_worker.transcribe(np.ones(32000,dtype=np.float32)*.1,model,'kk');self.assertEqual(result['text'],'Мәтін');self.assertEqual(result['segments'][0]['end'],1.0)
        self.assertEqual(model.transcribe.call_args.kwargs['task'],'transcribe');self.assertEqual(model.transcribe.call_args.kwargs['language'],'kk')
        model.transcribe.return_value=(iter([SimpleNamespace(text='bad',start=0.0,end=20.0)]),None)
        with self.assertRaises(ValueError):audio_worker.transcribe(np.ones(32000,dtype=np.float32),model,'ru')
    def test_model_fingerprint_and_offline_loading(self):
        import numpy as np
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);model_files(root);digest=audio_worker.model_digest(root)
            options=root/'options.json';options.write_text(json.dumps({'model_dir':folder,'model_digest':digest,'format':'wav','language':'ru'}));source=root/'input.audio';source.write_bytes(wav())
            model=Mock();model.model.is_multilingual=True
            with patch('audio_worker.decode',return_value=np.zeros(16000)),patch('faster_whisper.WhisperModel',return_value=model) as constructor:
                result=audio_worker.run(source,options);self.assertTrue(result['success']);self.assertTrue(constructor.call_args.kwargs['local_files_only']);self.assertEqual(constructor.call_args.kwargs['device'],'cpu')
            (root/'model.bin').write_bytes(b'changed');self.assertNotEqual(audio_worker.model_digest(root),digest)
            with self.assertRaises(ValueError):audio_worker.run(source,options)
    def test_cancel_kills_process_and_blocks_late_start(self):
        engine=audio_engine.AudioEngine();engine.digest='a'*64
        result=[];real=subprocess.Popen
        def fake(*args,**kwargs):return real([sys.executable,'-c','import time;time.sleep(30)'],**kwargs)
        def request():
            try:engine.transcribe(wav(),'audio/wav','ru','test-job',engine.digest)
            except ocr.ApiError as error:result.append(error.code)
        with patch.object(engine,'capabilities',return_value={'available':True}),patch('audio_engine.subprocess.Popen',side_effect=fake):
            task=threading.Thread(target=request);task.start()
            for _ in range(200):
                if engine.active:break
                time.sleep(.01)
            self.assertTrue(engine.active);engine.cancel('test-job');task.join(3);self.assertFalse(task.is_alive());self.assertEqual(result,['cancelled'])
            with self.assertRaises(ocr.ApiError) as caught:engine.transcribe(wav(),'audio/wav','ru','test-job',engine.digest)
            self.assertEqual(caught.exception.code,'cancelled')
        with self.assertRaises(ocr.ApiError):engine.cancel('../bad')
if __name__=='__main__':unittest.main()
