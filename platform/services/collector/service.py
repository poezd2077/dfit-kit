#!/usr/bin/env python3
"""Collector Service: сам собирает индикаторы мошенников из открытых источников.

Сервис ничего не отправляет наружу из базы платформы: он только читает открытые источники
(фиды фишинга, поток сертификатов, DNS, публичные Telegram-каналы) и передаёт находки ядру.
Ядро кладёт их в очередь «Находки», где следователь принимает их в инцидент или отклоняет.

Что и как часто собирать, задаёт администратор в ядре; сервис раз в минуту забирает настройки:
GET  /api/v1/internal/collector/config   (ядро)
POST /api/v1/internal/findings           (ядро) — пачка находок

API сервиса:
GET  /api/v1/health          -> состояние каждого источника
POST /api/v1/collector/run   {"source": "feeds"|"dnstwist"|"telegram"} -> запустить сбор сейчас
"""
import asyncio
import hmac
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import collector as C

NAME = "collector-service"
TOKEN = os.environ.get("TIP_SERVICE_TOKEN", "")
ADDR = os.environ.get("SERVICE_ADDR", "127.0.0.1:8106")
OWN_URL = os.environ.get("SERVICE_URL", "http://" + ADDR)
CORE_URL = os.environ.get("TIP_CORE_URL", "http://127.0.0.1:8080").rstrip("/")
CERTSTREAM_URL = os.environ.get("COLLECTOR_CERTSTREAM_URL", "").strip()
URLHAUS_KEY = os.environ.get("COLLECTOR_URLHAUS_KEY", "").strip()
PHISHTANK_KEY = os.environ.get("COLLECTOR_PHISHTANK_KEY", "").strip()
UA = "tip-collector/0.1 (+threat intelligence platform)"

# Как часто собирать, секунд.
EVERY = {"feeds": 3600, "dnstwist": 24 * 3600, "telegram": 1800}

CONFIG = {}  # последние настройки из ядра
CONFIG_LOCK = threading.Lock()
STATE = {s: {"last_run": None, "last_ok": None, "sent": 0, "error": None, "running": False}
         for s in ("feeds", "dnstwist", "telegram", "ct")}
WAKE = {s: threading.Event() for s in EVERY}
TG_LAST = {}  # канал -> номер последнего прочитанного поста


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def log(msg):
    print("[%s] %s" % (NAME, msg), file=sys.stderr, flush=True)


def cfg():
    with CONFIG_LOCK:
        return dict(CONFIG)


# ---------- связь с ядром ----------

def core(method, path, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(CORE_URL + "/api/v1" + path, data, method=method,
                                 headers={"Content-Type": "application/json", "X-Service-Token": TOKEN})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def send(items):
    """Передать находки ядру пачками по 500. Возвращает, сколько ядро сохранило."""
    kept = 0
    for i in range(0, len(items), 500):
        reply = core("POST", "/internal/findings", {"items": items[i:i + 500]}, timeout=60)
        kept += int(reply.get("stored", 0))
    return kept


def config_loop():
    while True:
        try:
            c = core("GET", "/internal/collector/config", timeout=5)
            with CONFIG_LOCK:
                CONFIG.clear()
                CONFIG.update(c)
        except (OSError, ValueError):
            pass
        time.sleep(60)


def register_loop():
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
        registered = ok
        time.sleep(30 if ok else 3)


# ---------- источники ----------

def fetch(url, headers=None, data=None, timeout=60, limit=20 * 1024 * 1024):
    req = urllib.request.Request(url, data, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit)


def collect_feeds(c):
    kw, brands = c.get("keywords", []), c.get("brands", [])
    items, problems = [], []
    try:
        items += C.feed_items("openphish", C.parse_openphish(fetch("https://openphish.com/feed.txt").decode("utf-8", "replace")), kw, brands)
    except (OSError, ValueError) as e:
        problems.append("OpenPhish: %s" % e)
    if URLHAUS_KEY:
        try:
            raw = fetch("https://urlhaus-api.abuse.ch/v1/urls/recent/", {"Auth-Key": URLHAUS_KEY}, data=b"")
            items += C.feed_items("urlhaus", C.parse_urlhaus(json.loads(raw)), kw, brands)
        except (OSError, ValueError) as e:
            problems.append("URLhaus: %s" % e)
    if PHISHTANK_KEY:
        try:
            raw = fetch("https://data.phishtank.com/data/%s/online-valid.json" % PHISHTANK_KEY, timeout=180, limit=200 * 1024 * 1024)
            items += C.feed_items("phishtank", C.parse_phishtank(json.loads(raw)), kw, brands)
        except (OSError, ValueError) as e:
            problems.append("PhishTank: %s" % e)
    return items, problems


def collect_dnstwist(c):
    import dnstwist  # тяжёлый импорт — только когда нужен
    items, problems = [], []
    for brand in c.get("brands", [])[:30]:
        try:
            rows = dnstwist.run(domain=brand, registered=True, format="null", threads=24)
            items += C.twist_items(brand, rows)
        except Exception as e:  # noqa: BLE001 — один бренд не должен останавливать остальные
            problems.append("%s: %s" % (brand, e))
    return items, problems


def collect_telegram(c):
    items, problems = [], []
    for raw in c.get("channels", [])[:50]:
        name = C.channel_name(raw)
        if not name:
            problems.append("%s: неверное имя канала" % raw)
            continue
        try:
            page = fetch("https://t.me/s/" + name, {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}, timeout=30).decode("utf-8", "replace")
            found, last = C.telegram_items(name, page, TG_LAST.get(name, 0))
            if "tgme_widget_message" not in page:
                problems.append("%s: у канала нет веб-просмотра или он закрыт" % name)
            TG_LAST[name] = last
            items += found
        except (OSError, ValueError) as e:
            problems.append("%s: %s" % (name, e))
        time.sleep(2)  # бережно к t.me
    return items, problems


COLLECTORS = {"feeds": collect_feeds, "dnstwist": collect_dnstwist, "telegram": collect_telegram}


def run_source(source):
    s = STATE[source]
    c = cfg()
    if not c.get(source + "_enabled"):
        return False
    s.update(running=True, last_run=now())
    try:
        items, problems = COLLECTORS[source](c)
        kept = send(items) if items else 0
        s.update(sent=s["sent"] + kept, error="; ".join(problems)[:500] or None, last_ok=now(), found=len(items), kept=kept)
        log("%s: найдено %d, в очередь %d%s" % (source, len(items), kept, "; " + s["error"] if s["error"] else ""))
    except Exception as e:  # noqa: BLE001
        s["error"] = str(e)[:500]
        log("%s: ошибка %r" % (source, e))
    finally:
        s["running"] = False
    return True


def source_loop(source):
    time.sleep(15)  # дать ядру и настройкам подняться
    while True:
        ran = run_source(source)
        # Выключенный источник проверяем раз в минуту: вдруг администратор его включил.
        WAKE[source].wait(EVERY[source] if ran else 60)
        WAKE[source].clear()


def ct_loop():
    """Поток новых сертификатов: держим соединение, раз в 30 секунд отправляем отобранное."""
    if not CERTSTREAM_URL:
        STATE["ct"]["error"] = "не задан COLLECTOR_CERTSTREAM_URL (./run.sh certstream)"
        return
    import websockets

    async def stream():
        seen, batch, last_send, checked = set(), [], time.time(), 0
        while True:
            c = cfg()
            if not c.get("ct_enabled"):
                STATE["ct"]["error"] = None
                await asyncio.sleep(30)
                continue
            try:
                async with websockets.connect(CERTSTREAM_URL, max_size=2 ** 22, ping_interval=30) as ws:
                    STATE["ct"].update(error=None, last_run=now())
                    while cfg().get("ct_enabled"):
                        msg = json.loads(await asyncio.wait_for(ws.recv(), 60))
                        c = cfg()
                        domains = msg.get("data") or []
                        checked += len(domains)
                        batch += C.ct_matches(domains, c.get("keywords", []), c.get("brands", []), seen)
                        if len(seen) > 200_000:
                            seen.clear()
                        if time.time() - last_send > 30:
                            STATE["ct"]["checked"] = checked
                            if batch:
                                kept = await asyncio.to_thread(send, batch)
                                STATE["ct"].update(sent=STATE["ct"]["sent"] + kept, last_ok=now())
                                batch = []
                            last_send = time.time()
            except Exception as e:  # noqa: BLE001 — переподключаемся
                STATE["ct"]["error"] = "поток сертификатов: %s" % e
                await asyncio.sleep(15)

    asyncio.run(stream())


# ---------- HTTP ----------

class Handler(BaseHTTPRequestHandler):
    server_version = "tip-collector"

    def reply(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def fail(self, status, code, message):
        self.reply(status, {"success": False, "error": {"code": code, "message": message}})

    def do_GET(self):
        if self.path == "/api/v1/health":
            self.reply(200, {"success": True, "service": NAME, "sources": STATE,
                             "certstream": bool(CERTSTREAM_URL), "urlhaus": bool(URLHAUS_KEY), "phishtank": bool(PHISHTANK_KEY)})
        else:
            self.fail(404, "not_found", "Маршрут API: не найдено")

    def do_POST(self):
        if self.path != "/api/v1/collector/run":
            return self.fail(404, "not_found", "Маршрут API: не найдено")
        sent = self.headers.get("X-Service-Token", "")
        if not TOKEN or not hmac.compare_digest(sent.encode(), TOKEN.encode()):
            return self.fail(401, "unauthorized", "Нужен токен ядра")
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) if 0 < length <= 4096 else b"{}")
            source = body.get("source") if isinstance(body, dict) else None
        except ValueError:
            source = None
        if source not in WAKE:
            return self.fail(400, "bad_request", "Источник: feeds, dnstwist или telegram")
        WAKE[source].set()
        self.reply(200, {"success": True, "started": source})

    def log_message(self, *args):
        pass


def main():
    if not TOKEN:
        sys.exit("%s: не задан TIP_SERVICE_TOKEN (общий токен ядра и сервисов)" % NAME)
    host, port = ADDR.rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port)), Handler)
    print("%s запущен: http://%s (поток сертификатов: %s)" % (NAME, ADDR, CERTSTREAM_URL or "не подключён"), flush=True)
    for target in (register_loop, config_loop, ct_loop):
        threading.Thread(target=target, daemon=True).start()
    for source in EVERY:
        threading.Thread(target=source_loop, args=(source,), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
