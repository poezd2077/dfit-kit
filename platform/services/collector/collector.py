"""Collector Service: разбор и отбор того, что приходит из открытых источников.

Здесь только чистые функции без сети — их проверяют тесты. Сеть и расписание — в service.py.

Источники:
  * фиды фишинга (OpenPhish; URLhaus и PhishTank — если задан ключ);
  * поток новых сертификатов (certstream) — домены, похожие на бренды;
  * dnstwist — зарегистрированные домены, похожие на домены брендов;
  * публичные Telegram-каналы (t.me/s/<канал>) — телефоны, ссылки, сайты из постов.

Находка — словарь {source, type, value, context, url, matched, keep_if_known}.
keep_if_known=True значит: «оставить, только если индикатор уже есть в базе платформы».
"""
import html
import re
import unicodedata

# Буквы, которыми подделывают латиницу: кириллица и цифры.
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "к": "k", "х": "x", "у": "y", "і": "i", "ј": "j",
    "ѕ": "s", "һ": "h", "ԛ": "q", "ԝ": "w", "ӏ": "l", "ɑ": "a", "ο": "o", "ν": "v",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s",
})


def skeleton(domain):
    """Домен, приведённый к «скелету»: юникод из punycode, без диакритики, похожие буквы — латиницей."""
    d = domain.strip().lower().lstrip("*.").rstrip(".")
    try:
        d = d.encode("ascii").decode("idna") if "xn--" in d else d
    except UnicodeError:
        pass
    d = unicodedata.normalize("NFKD", d)
    d = "".join(c for c in d if not unicodedata.combining(c))
    return d.translate(CONFUSABLES)


def clean_domain(domain):
    return domain.strip().lower().lstrip("*.").rstrip(".")


def is_legit(domain, brands):
    """Домен — сам бренд или его поддомен."""
    d = clean_domain(domain)
    return any(d == b or d.endswith("." + b) for b in brands)


def brand_match(domain, keywords, brands):
    """Какое ключевое слово бренда есть в домене (с учётом подмены букв), если домен не принадлежит бренду.

    Слово ищется внутри одной части домена (между точками): как отдельное слово через дефис
    («kaspi-bonus»), в начале или в конце части («kaspibonus», «mykaspi») или с дефисами внутри
    («k-a-s-p-i»). В середине чужого слова не считается: «bosniaandherzegovina» — не «egov»."""
    if not domain or is_legit(domain, brands):
        return None
    labels = skeleton(domain).split(".")
    for k in keywords:
        k = k.strip().lower()
        if len(k) < 4:
            continue
        for label in labels:
            parts = [p for p in label.split("-") if p]
            joined = "".join(parts)
            if any(p == k or p.startswith(k) or p.endswith(k) for p in parts) or joined == k or joined.startswith(k) or joined.endswith(k):
                return k
    return None


def ct_matches(domains, keywords, brands, seen):
    """Отбор из пачки доменов потока сертификатов. seen — множество уже отправленных (меняется)."""
    out = []
    for raw in domains:
        d = clean_domain(raw)
        if not d or d in seen:
            continue
        k = brand_match(d, keywords, brands)
        if k:
            seen.add(d)
            out.append({"source": "ct", "type": "domain", "value": d, "matched": k,
                        "context": "Новый сертификат для домена, похожего на «%s»" % k, "url": "https://crt.sh/?q=" + d})
    return out


# ---------- фиды ----------

def host_of(url):
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#:@]+(?:@[^/?#:]+)?)", url.strip(), re.I)
    if not m:
        return None
    host = m.group(1).split("@")[-1].lower()
    return host[4:] if host.startswith("www.") else host


def feed_items(source, urls, keywords, brands, limit=5000):
    """Ссылки из фида. Похожие на бренд — в очередь всегда, остальные — только если уже есть в базе."""
    out = []
    for u in urls[:limit]:
        u = u.strip()
        if not u.lower().startswith(("http://", "https://")) or len(u) > 500:
            continue
        host = host_of(u) or ""
        k = brand_match(host, keywords, brands)
        out.append({"source": "feed:" + source, "type": "url", "value": u, "matched": k,
                    "context": "Фишинговая ссылка в фиде %s" % source, "url": None, "keep_if_known": k is None})
    return out


def parse_openphish(text):
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def parse_urlhaus(data):
    """Ответ urlhaus-api.abuse.ch/v1/urls/recent/."""
    return [u.get("url", "") for u in (data or {}).get("urls", []) if isinstance(u, dict)]


def parse_phishtank(data):
    return [u.get("url", "") for u in (data or []) if isinstance(u, dict)]


# ---------- dnstwist ----------

# Способы подделки, которыми пользуются фишеры. Пропуск, перестановка и замена одной буквы
# (omission, transposition, bitsquatting…) дают в основном чужие обычные сайты: kapi.kz, gov.kz.
PHISHY_FUZZERS = {"homoglyph", "hyphenation", "addition", "tld-swap", "various", "dictionary", "subdomain", "cyrillic"}


def twist_items(brand, rows):
    """Зарегистрированные похожие домены. Отбрасываем защитные регистрации самого бренда
    (тот же IP или те же серверы имён, что у настоящего домена) и случайные «опечатки»:
    оставляем фишинговые способы подделки или домены, где целиком есть имя бренда."""
    name = brand.split(".")[0]
    original = next((r for r in rows if r.get("fuzzer") == "*original"), {})
    good = lambda xs: {x for x in (xs or []) if not str(x).startswith("!")}  # noqa: E731
    own_a, own_ns = good(original.get("dns_a")), good(original.get("dns_ns"))
    out = []
    for r in rows:
        d = clean_domain(r.get("domain", ""))
        if r.get("fuzzer") == "*original" or not d or d == brand:
            continue
        if r.get("fuzzer") not in PHISHY_FUZZERS and name not in d.replace("-", ""):
            continue
        a, ns, mx = good(r.get("dns_a")), good(r.get("dns_ns")), good(r.get("dns_mx"))
        if not (a or ns or mx):
            continue  # не резолвится — пока не опасен
        if (a and a & own_a) or (ns and ns & own_ns):
            continue  # принадлежит владельцу бренда
        details = ["способ: %s" % r.get("fuzzer", "?")]
        if a:
            details.append("IP: " + ", ".join(sorted(a)[:3]))
        if mx:
            details.append("есть почта (MX)")
        out.append({"source": "dnstwist", "type": "domain", "value": d, "matched": brand,
                    "context": "Зарегистрирован домен, похожий на %s (%s)" % (brand, "; ".join(details)), "url": None})
    return out


# ---------- Telegram ----------

POST_RE = re.compile(r'data-post="([^"]+)"(.*?)(?=data-post="|\Z)', re.S)
TEXT_RE = re.compile(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', re.S)
PHONE_RE = re.compile(r"(?<![\d+])(?:\+7|8)[\s\- (]*([3-9]\d{2})[\s\- )]*(\d{3})[\s\- ]*(\d{2})[\s\- ]*(\d{2})(?!\d)")
INTL_PHONE_RE = re.compile(r"(?<![\w+])\+(?!7)[1-9][\d\s\-\u00a0()]{6,20}\d(?!\d)")
URL_RE = re.compile(r"https?://[^\s<>\"'«»]+", re.I)
DOMAIN_RE = re.compile(r"(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:kz|ru|com|net|org|xyz|top|site|online|info|shop|click|link|app|pro|me|io|cc|biz|store|live|icu|vip))(?![\w.-])", re.I)
SKIP_HOSTS = ("t.me", "telegram.me", "telegram.org", "telegra.ph")


def html_text(fragment):
    t = re.sub(r"<br\s*/?>", "\n", fragment)
    links = re.findall(r'href="(https?://[^"]+)"', t)
    t = re.sub(r"<[^>]+>", "", t)
    return html.unescape(t).strip(), [html.unescape(u) for u in links]


def telegram_posts(page):
    """Посты публичной страницы t.me/s/<канал>: [(id, номер поста, текст, ссылки)]."""
    out = []
    for post, body in POST_RE.findall(page):
        m = TEXT_RE.search(body)
        if not m:
            continue
        text, links = html_text(m.group(1))
        try:
            num = int(post.rsplit("/", 1)[1])
        except (IndexError, ValueError):
            continue
        out.append((post, num, text, links))
    return out


def extract(text, links=()):
    """Телефоны, ссылки и сайты из текста поста."""
    found = []
    for m in PHONE_RE.finditer(text):
        found.append(("phone", "+7" + "".join(m.groups())))
    # Номера других стран — только с «+» и кодом страны.
    for m in INTL_PHONE_RE.finditer(PHONE_RE.sub(" ", text)):
        digits = re.sub(r"\D", "", m.group())
        if 8 <= len(digits) <= 15:
            found.append(("phone", "+" + digits))
    for u in list(URL_RE.findall(text)) + list(links):
        u = u.rstrip(".,;:!?)»")
        host = host_of(u) or ""
        if host and not any(host == s or host.endswith("." + s) for s in SKIP_HOSTS):
            found.append(("url", u))
    for d in DOMAIN_RE.findall(text):
        d = d.lower()
        if not any(d == s or d.endswith("." + s) for s in SKIP_HOSTS):
            found.append(("domain", d[4:] if d.startswith("www.") else d))
    seen, out = set(), []
    for item in found:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def telegram_items(channel, page, after=0):
    """Находки из постов канала новее поста after. Возвращает (находки, номер последнего поста)."""
    items, last = [], after
    for post, num, text, links in telegram_posts(page):
        last = max(last, num)
        if num <= after:
            continue
        snippet = re.sub(r"\s+", " ", text)[:300]
        for kind, value in extract(text, links):
            items.append({"source": "telegram:" + channel, "type": kind, "value": value, "matched": None,
                          "context": snippet, "url": "https://t.me/" + post})
    return items, last


def channel_name(raw):
    """«@name», «t.me/name», «https://t.me/s/name» -> «name»."""
    r = raw.strip()
    r = re.sub(r"^(?:https?://)?(?:t\.me|telegram\.me)/(?:s/)?", "", r, flags=re.I).lstrip("@").split("/")[0]
    return r if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,31}", r) else None
