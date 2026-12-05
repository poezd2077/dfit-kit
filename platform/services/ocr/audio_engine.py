"""Один локальный процесс аудио, ограниченный по времени, памяти и отменяемый по ID."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from ocr import ApiError,MAX_FILE
from audio_worker import model_digest


def audio_format(data,mime):
    valid=(mime=='audio/wav' and data[:4]==b'RIFF' and data[8:12]==b'WAVE'
        or mime=='audio/flac' and data.startswith(b'fLaC')
        or mime=='audio/ogg' and data.startswith(b'OggS')
        or mime=='audio/mpeg' and (data.startswith(b'ID3') or len(data)>2 and data[0]==255 and data[1]&0xE0==0xE0))
    if not valid:raise ApiError(415,'unsupported_audio','Нужен сохранённый WAV, MP3, OGG или FLAC')
    return {'audio/wav':'wav','audio/flac':'flac','audio/ogg':'ogg','audio/mpeg':'mp3'}[mime]

class AudioEngine:
    def __init__(self,directory=''):
        self.directory=str(Path(directory).expanduser().resolve()) if directory else ''
        self.digest='';self.lock=threading.Lock();self.active={};self.cancelled={}
        if self.directory:
            try:self.digest=model_digest(self.directory)
            except (ValueError,OSError):pass
    def capabilities(self):
        installed=all(importlib.util.find_spec(module) is not None for module in ('faster_whisper','av','numpy')) and bool(shutil.which('prlimit'))
        return {'configured':bool(self.digest),'available':installed and bool(self.digest),'model_digest':self.digest or None,'languages':['ru','kk','en'],'max_seconds':300,'max_file_bytes':MAX_FILE}
    @staticmethod
    def valid_id(value):return isinstance(value,str) and bool(re.fullmatch(r'[A-Za-z0-9_-]{1,128}',value))
    @staticmethod
    def stop(process):
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        try:process.wait(timeout=3)
        except subprocess.TimeoutExpired:pass
    def cancel(self,job_id):
        if not self.valid_id(job_id):raise ApiError(400,'bad_request','Неверный ID задания')
        with self.lock:
            self.cancelled={k:v for k,v in self.cancelled.items() if time.monotonic()-v<86400}
            if len(self.cancelled)>=10000 and job_id not in self.cancelled:raise ApiError(429,'busy','Слишком много отмен')
            self.cancelled[job_id]=time.monotonic();process=self.active.get(job_id)
        if process is not None:self.stop(process)
        return {'success':True}
    def transcribe(self,data,mime,language,job_id,expected):
        if not self.valid_id(job_id) or language not in ('ru','kk','en'):raise ApiError(400,'bad_request','Нужны ID задания и язык ru/kk/en')
        if not data or len(data)>MAX_FILE:raise ApiError(413,'file_too_large','Аудио: от 1 байта до 5 МиБ')
        format_name=audio_format(data,mime)
        if not self.capabilities()['available']:raise ApiError(503,'audio_unavailable','Не настроена локальная модель распознавания речи')
        if expected!=self.digest:raise ApiError(409,'model_changed','Модель распознавания изменилась')
        with tempfile.TemporaryDirectory(prefix='tip-audio-') as directory:
            root=Path(directory);source=root/'input.audio';options=root/'options.json';source.write_bytes(data)
            options.write_text(json.dumps({'model_dir':self.directory,'model_digest':self.digest,'format':format_name,'language':language}))
            command=['prlimit','--as=8589934592','--cpu=600','--fsize=33554432','--',sys.executable,str(Path(__file__).with_name('audio_worker.py')),str(source),str(options)]
            env={**os.environ,'HF_HUB_OFFLINE':'1','TRANSFORMERS_OFFLINE':'1','HF_HUB_DISABLE_TELEMETRY':'1','OMP_NUM_THREADS':'2','OPENBLAS_NUM_THREADS':'1','TMPDIR':directory,'HOME':directory}
            with tempfile.TemporaryFile(dir=directory) as output:
                with self.lock:
                    if job_id in self.cancelled:raise ApiError(409,'cancelled','Задание отменено')
                    if self.active:raise ApiError(429,'busy','Расшифровка уже выполняется')
                    process=subprocess.Popen(command,stdout=output,stderr=subprocess.DEVNULL,cwd=directory,env=env,start_new_session=True);self.active[job_id]=process
                try:
                    try:process.wait(timeout=300)
                    except subprocess.TimeoutExpired:
                        self.stop(process);raise ApiError(504,'timeout','Превышено время расшифровки') from None
                    with self.lock:cancelled=job_id in self.cancelled
                    if cancelled:raise ApiError(409,'cancelled','Задание отменено')
                    if process.returncode:raise ApiError(422,'invalid_audio','Аудио повреждено или превышает ограничения обработки')
                    output.seek(0);raw=output.read(1024*1024+1)
                    if len(raw)>1024*1024:raise ApiError(422,'transcript_too_large','Расшифровка слишком большая')
                    result=json.loads(raw)
                    if result.get('success') is not True:
                        raise ApiError(409 if result.get('error')=='model_changed' else 422,'transcription_failed','Не удалось распознать аудио. Проверьте формат, длительность до 5 минут и локальную модель')
                    return {k:v for k,v in result.items() if k!='success'}
                finally:
                    if process.poll() is None:self.stop(process)
                    with self.lock:self.active.pop(job_id,None)
