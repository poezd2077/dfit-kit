"""Изолированные процессы заданий: ограничение очереди, отмена и таймаут группы."""
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

ID = re.compile(r'[A-Za-z0-9_-]{1,128}\Z')


class ProcessJobs:
    def __init__(self, script, limit=2):
        self.script = script
        self.slots = threading.BoundedSemaphore(limit)
        self.lock = threading.Lock()
        self.active = {}
        self.cancelled = {}

    @staticmethod
    def stop(process):
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=2)
        except ProcessLookupError:
            pass

    def cancel(self, job_id):
        if not isinstance(job_id, str) or not ID.fullmatch(job_id):
            return 400, {'success': False, 'error': {'code': 'bad_request', 'message': 'Неверный ID задания'}}
        with self.lock:
            self.cancelled = {key: at for key, at in self.cancelled.items() if time.monotonic() - at < 86400}
            if len(self.cancelled) >= 10000 and job_id not in self.cancelled:
                return 429, {'success': False, 'error': {'code': 'busy', 'message': 'Слишком много отмен'}}
            # Запрет сохраняется и при отмене раньше прихода запроса execute.
            self.cancelled[job_id] = time.monotonic()
            process = self.active.get(job_id)
        if process is not None:
            self.stop(process)
        return 200, {'success': True, 'cancel_requested': True}

    def run(self, job_id, payload, timeout):
        if not isinstance(job_id, str) or not ID.fullmatch(job_id):
            return 400, {'success': False, 'error': {'code': 'bad_request', 'message': 'Неверный ID задания'}}
        if not self.slots.acquire(blocking=False):
            return 429, {'success': False, 'error': {'code': 'busy', 'message': 'Сервис занят'}}
        process = None
        try:
            with self.lock:
                if job_id in self.active:
                    return 409, {'success': False, 'error': {'code': 'busy', 'message': 'Задание уже запущено'}}
                if job_id in self.cancelled:
                    return 409, {'success': False, 'error': {'code': 'cancelled', 'message': 'Задание отменено'}}
                process = subprocess.Popen([sys.executable, '-B', self.script], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
                self.active[job_id] = process
            try:
                raw, _ = process.communicate(json.dumps(payload, ensure_ascii=False).encode(), timeout=timeout)
            except subprocess.TimeoutExpired:
                self.stop(process)
                return 504, {'success': False, 'error': {'code': 'timeout', 'message': 'Превышено время задания'}}
            with self.lock:
                cancelled = job_id in self.cancelled
            if cancelled:
                return 409, {'success': False, 'error': {'code': 'cancelled', 'message': 'Задание отменено'}}
            if process.returncode != 0 or len(raw) > 1024 * 1024:
                raise ValueError
            reply = json.loads(raw)
            if not isinstance(reply, dict) or not isinstance(reply.get('status'), int) or not isinstance(reply.get('body'), dict):
                raise ValueError
            return reply['status'], reply['body']
        except (ValueError, OSError):
            return 502, {'success': False, 'error': {'code': 'worker_failed', 'message': 'Обработчик задания не завершил запрос'}}
        finally:
            if process is not None:
                if process.poll() is None:
                    self.stop(process)
                for stream in [process.stdin, process.stdout, process.stderr]:
                    if stream is not None:
                        stream.close()
                with self.lock:
                    self.active.pop(job_id, None)
            self.slots.release()
