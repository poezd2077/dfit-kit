"""Сведения о домене из открытых источников: DNS и RDAP (преемник WHOIS).

Это единственное место платформы, которое обращается во внешний мир, и только
по явной просьбе следователя. Наружу уходит одно имя домена, больше ничего.
"""
import datetime
import json
import re
import socket
import urllib.error
import urllib.request

RDAP_URL = "https://rdap.org/domain/"   # перенаправляет к реестру нужной зоны
TIMEOUT = 8
DOMAIN_RE = re.compile(r"(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", re.I)
RESERVED = (".test", ".example", ".invalid", ".localhost", ".local")


def valid_domain(name):
    """Только обычное имя домена: без схемы, пути, пробелов и числовых адресов."""
    return bool(DOMAIN_RE.fullmatch(name or ""))


def parse_rdap(data, today=None):
    """Достаёт из ответа RDAP дату регистрации, возраст, регистратора и серверы имён."""
    events = {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in data.get("events", [])}
    registered = events.get("registration") or None
    age = None
    if registered:
        now = datetime.date.fromisoformat(today) if today else datetime.datetime.now(datetime.timezone.utc).date()
        try:
            age = (now - datetime.date.fromisoformat(registered)).days
        except ValueError:
            registered = None
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    registrar = item[3]
    return {
        "registered": registered,
        "expires": events.get("expiration") or None,
        "age_days": age,
        "registrar": registrar,
        "nameservers": sorted({(n.get("ldhName") or "").lower() for n in data.get("nameservers", []) if n.get("ldhName")}),
        "status": data.get("status", [])[:6],
    }


def resolve(domain):
    """IP-адреса домена (DNS)."""
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({i[4][0] for i in infos})[:8]


def lookup(domain):
    """Всё, что удалось узнать о домене. Ошибки источников не роняют запрос."""
    domain = domain.strip().lower().rstrip(".")
    result = {"domain": domain, "addresses": [], "registered": None, "expires": None, "age_days": None,
              "registrar": None, "nameservers": [], "status": [], "notes": []}
    if not valid_domain(domain):
        result["notes"].append("Это не имя домена")
        return result
    if domain.endswith(RESERVED):
        result["notes"].append("Зарезервированная зона: настоящих сайтов в ней нет, наружу запрос не отправлялся")
        return result
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(TIMEOUT)
    try:
        result["addresses"] = resolve(domain)
        if not result["addresses"]:
            result["notes"].append("Домен не отвечает в DNS: не существует или выключен")
        req = urllib.request.Request(RDAP_URL + domain, headers={"Accept": "application/rdap+json", "User-Agent": "tip-analyzer"})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                result.update(parse_rdap(json.loads(r.read(2_000_000))))
        except urllib.error.HTTPError as e:
            result["notes"].append("Реестр не знает такой домен" if e.code == 404 else "Реестр ответил ошибкой %d" % e.code)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            result["notes"].append("Реестр доменов недоступен")
    finally:
        socket.setdefaulttimeout(old)
    return result
