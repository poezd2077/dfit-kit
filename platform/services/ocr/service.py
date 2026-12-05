#!/usr/bin/env python3
"""OCR Service: локальное извлечение текста, без базы и внешнего OCR API."""
import hmac
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ocr import ApiError, Engine, MAX_FILE
from audio_engine import AudioEngine

NAME = "ocr-service"
MAX_BODY = MAX_FILE
MAX_RESPONSE = 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# Токены и материалы нельзя отправлять через системный прокси или переадресацию.
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def request_json(url, body=None, headers=None, timeout=2):
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode()
    request = urllib.request.Request(url, data, {"Content-Type": "application/json", **(headers or {})})
    try:
        with HTTP.open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ApiError(502, "bad_response", "Ответ сервера слишком большой")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError
        return result
    except (TimeoutError, socket.timeout):
        raise ApiError(504, "timeout", "Превышено время ожидания ядра") from None
    except (OSError, ValueError):
        raise ApiError(503, "runtime_unavailable", "Ядро недоступно или вернуло неверный ответ") from None




class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, token, runtime):
        self.token, self.runtime = token, runtime
        self.slots = threading.BoundedSemaphore(2)
        self.audio = AudioEngine(os.environ.get("TIP_WHISPER_MODEL_DIR", ""))
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "tip-ocr"

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def reply(self, status, payload):
        raw = json.dumps(payload, ensure_ascii=False).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except OSError:
            pass

    def image_reply(self, data):
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'image/png')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass

    def fail(self, error):
        self.reply(error.status, {"success": False, "error": {"code": error.code, "message": error.message}})

    def authorized(self):
        token = self.server.token
        return bool(token) and hmac.compare_digest(self.headers.get("X-Service-Token", "").encode(), token.encode())

    def do_GET(self):
        if self.path == "/api/v1/health":
            return self.reply(200, {"success": True, "service": NAME})
        if not self.authorized():
            return self.fail(ApiError(401, "unauthorized", "Нужен токен ядра"))
        if self.path == "/api/v1/audio/capabilities":
            return self.reply(200,{"success":True,**self.server.audio.capabilities()})
        if self.path == "/api/v1/capabilities":
            return self.reply(200, {"success": True, **self.server.runtime.capabilities()})
        self.fail(ApiError(404, "not_found", "Маршрут API: не найдено"))

    def do_POST(self):
        if not self.authorized():
            return self.fail(ApiError(401, "unauthorized", "Нужен токен ядра"))
        if self.path not in ("/api/v1/extract", "/api/v1/faces/detect", "/api/v1/faces/redact", "/api/v1/images/fingerprint", "/api/v1/audio/transcribe", "/api/v1/audio/cancel"):
            return self.fail(ApiError(404, "not_found", "Маршрут API: не найдено"))
        if self.path == '/api/v1/audio/cancel':
            try:
                length=int(self.headers.get('Content-Length','0'))
                if self.headers.get('Transfer-Encoding') or not 0<length<=1024:raise ApiError(400,'bad_request','Неверный запрос отмены')
                body=json.loads(self.rfile.read(length));return self.reply(200,self.server.audio.cancel(body.get('id')))
            except ApiError as error:return self.fail(error)
            except (ValueError,AttributeError):return self.fail(ApiError(400,'bad_request','Неверный запрос отмены'))
        if not self.server.slots.acquire(blocking=False):
            return self.fail(ApiError(429, "busy", "OCR занят, повторите позже"))
        try:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if self.headers.get("Transfer-Encoding") or not 0 < length <= MAX_BODY:
                raise ApiError(413, "file_too_large", "Размер файла: от 1 байта до 5 МиБ")
            data = self.rfile.read(length)
            if len(data) != length:
                raise ApiError(400, "bad_request", "Файл получен не полностью")
            mime = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            language = self.headers.get("X-OCR-Language", "ru")
            if self.path == '/api/v1/audio/transcribe':
                self.reply(200,{'success':True,**self.server.audio.transcribe(data,mime,self.headers.get('X-Audio-Language','ru'),self.headers.get('X-Job-ID'),self.headers.get('X-Audio-Model'))})
            elif self.path == '/api/v1/images/fingerprint':
                self.reply(200,{'success':True,**self.server.runtime.fingerprint(data,mime)})
            elif self.path == '/api/v1/extract':
                self.reply(200, {"success": True, **self.server.runtime.extract(data, mime, language)})
            else:
                action = self.path.rsplit('/', 1)[-1]
                try:
                    encoded = self.headers.get('X-Face-Regions', '[]')
                    if len(encoded) > 8000:
                        raise ValueError
                    regions = json.loads(encoded)
                except ValueError:
                    raise ApiError(400, 'bad_request', 'Неверное выделение областей') from None
                result = self.server.runtime.faces(data, mime, action, regions, self.headers.get('X-Face-Mode', 'blur'))
                if action == 'detect':
                    self.reply(200, {'success': True, **result})
                else:
                    self.image_reply(result)
        except ApiError as error:
            self.fail(error)
        except OSError:
            self.fail(ApiError(400, "bad_request", "Не удалось прочитать файл"))
        except Exception:
            self.fail(ApiError(500, "internal", "Внутренняя ошибка OCR"))
        finally:
            self.server.slots.release()

    def unsupported(self):
        if not self.authorized():
            return self.fail(ApiError(401, "unauthorized", "Нужен токен ядра"))
        self.fail(ApiError(405, "method_not_allowed", "Метод API не поддерживается"))

    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = unsupported

    def log_message(self, *args):
        pass


def register_once(core_url, own_url, token):
    result = request_json(core_url.rstrip("/") + "/api/v1/internal/services/register",
                          {"name": NAME, "url": own_url, "api_version": "v1"}, {"X-Service-Token": token})
    return result.get("success") is True


def register_loop(core_url, own_url, token):
    while True:
        try:
            registered = register_once(core_url, own_url, token)
        except ApiError:
            registered = False
        time.sleep(30 if registered else 3)


def main():
    token = os.environ.get("TIP_SERVICE_TOKEN", "")
    if not token:
        raise SystemExit("ocr-service: не задан TIP_SERVICE_TOKEN")
    runtime = Engine(os.environ.get("OCR_TESSDATA_DIR"))
    addr = os.environ.get("OCR_SERVICE_ADDR", os.environ.get("SERVICE_ADDR", "127.0.0.1:8108"))
    host, port = addr.rsplit(":", 1)
    own = os.environ.get("SERVICE_URL", "http://" + addr)
    core = os.environ.get("TIP_CORE_URL", "http://127.0.0.1:8080")
    server = Server((host, int(port)), token, runtime)
    threading.Thread(target=register_loop, args=(core, own, token), daemon=True).start()
    print("ocr-service запущен: http://" + addr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
