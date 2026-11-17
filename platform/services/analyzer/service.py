#!/usr/bin/env python3
"""Analyzer Service: разбор текста жалобы, оценка угрозы, описание сети, сведения о домене.

Написан на Python, чтобы показать: сервисы платформы могут быть на разных языках.
Правила те же, что у сервисов на Rust: общий токен в заголовке X-Service-Token,
открытый /api/v1/health, регистрация в ядре, единый формат ошибок.

POST /api/v1/text/extract   {"text": "..."}            -> индикаторы и приёмы мошенников
POST /api/v1/threat/score   {title, description, ...}  -> оценка 0–100 и причины
POST /api/v1/threat/summary {title, incidents, ...}    -> описание сети словами
POST /api/v1/enrich/domain  {"domain": "example.kz"}   -> DNS и RDAP (запрос во внешний мир)
"""
import hmac
import json
import os
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import analysis
import enrich

NAME = "analyzer-service"
TOKEN = os.environ.get("TIP_SERVICE_TOKEN", "")
ADDR = os.environ.get("SERVICE_ADDR", "127.0.0.1:8104")
OWN_URL = os.environ.get("SERVICE_URL", "http://" + ADDR)
CORE_URL = os.environ.get("TIP_CORE_URL", "http://127.0.0.1:8080").rstrip("/")
MAX_BODY = 2 * 1024 * 1024


def handle_extract(body):
    text = str(body.get("text", ""))[:100_000]
    return {"indicators": analysis.extract(text), "markers": analysis.markers(text)}


def handle_domain(body):
    return {"result": enrich.lookup(str(body.get("domain", "")))}


ROUTES = {
    "/api/v1/text/extract": handle_extract,
    "/api/v1/threat/score": lambda body: analysis.score(body),
    "/api/v1/threat/summary": lambda body: {"summary": analysis.summarize(body)},
    "/api/v1/enrich/domain": handle_domain,
}


class Handler(BaseHTTPRequestHandler):
    server_version = "tip-analyzer"

    def reply(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def fail(self, status, code, message):
        self.reply(status, {"success": False, "error": {"code": code, "message": message}})

    def do_GET(self):
        if self.path == "/api/v1/health":
            self.reply(200, {"success": True, "service": NAME})
        else:
            self.fail(404, "not_found", "Маршрут API: не найдено")

    def do_POST(self):
        handler = ROUTES.get(self.path)
        if handler is None:
            return self.fail(404, "not_found", "Маршрут API: не найдено")
        sent = self.headers.get("X-Service-Token", "")
        if not TOKEN or not hmac.compare_digest(sent.encode(), TOKEN.encode()):
            return self.fail(401, "unauthorized", "Нужен токен ядра")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            return self.fail(413, "bad_request", "Слишком большой запрос")
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self.fail(400, "bad_request", "Нужен JSON-объект")
        try:
            self.reply(200, {"success": True, **handler(body)})
        except Exception as e:  # сбой в разборе не должен ронять сервис
            print("[%s] ошибка в %s: %r" % (NAME, self.path, e), file=sys.stderr, flush=True)
            self.fail(500, "internal", "Внутренняя ошибка")

    def log_message(self, *args):  # без строки в журнал на каждый запрос
        pass


def register_loop():
    """Сообщаем ядру свой адрес; повторяем и после успеха — ядро могло перезапуститься."""
    body = json.dumps({"name": NAME, "url": OWN_URL, "api_version": "v1"}).encode()
    registered = False
    while True:
        ok = False
        try:
            req = urllib.request.Request(CORE_URL + "/api/v1/internal/services/register", body,
                                         {"Content-Type": "application/json", "X-Service-Token": TOKEN})
            with urllib.request.urlopen(req, timeout=2) as r:
                ok = r.status == 200
        except OSError:
            pass
        if ok and not registered:
            print("%s: зарегистрирован в ядре %s" % (NAME, CORE_URL), flush=True)
        elif registered and not ok:
            print("%s: ядро недоступно, жду" % NAME, flush=True)
        registered = ok
        time.sleep(30 if ok else 3)


def main():
    if not TOKEN:
        sys.exit("%s: не задан TIP_SERVICE_TOKEN (общий токен ядра и сервисов)" % NAME)
    host, port = ADDR.rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port)), Handler)
    print("%s запущен: http://%s" % (NAME, ADDR), flush=True)
    threading.Thread(target=register_loop, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
