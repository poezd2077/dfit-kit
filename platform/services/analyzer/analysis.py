"""Разбор текста жалобы и оценка угрозы. Только стандартная библиотека Python.

Здесь чистые функции без сети: их проверяют тесты (test_analysis.py).
"""
import re

# ---------- извлечение индикаторов из текста ----------

URL_RE = re.compile(r"https?://[^\s<>\"'«»]+", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.U)
CARD_RE = re.compile(r"(?<![\w+])(?:[0-9][ \u00a0\u202f\-]?){12,18}[0-9](?![ \u00a0\u202f\-]?[0-9]|\w)")
IBAN_RE = re.compile(r"(?<!\w)KZ[0-9]{2}(?:[ \u00a0\u202f]?[A-Z0-9]){16}(?!\w)", re.I)
BITCOIN_RE = re.compile(r"(?<!\w)(?:bc1[ac-hj-np-z02-9]{11,87}|[13][1-9A-HJ-NP-Za-km-z]{25,34})(?!\w)", re.I)
ETHEREUM_RE = re.compile(r"(?<!\w)0x[0-9a-f]{40}(?!\w)", re.I)
TRON_RE = re.compile(r"(?<!\w)T[1-9A-HJ-NP-Za-km-z]{33}(?!\w)")
PHONE_RE = re.compile(r"(?<![\d+])(?:\+7|8|7)[\s\-(]*\d{3}[\s\-)]*\d{3}[\s\-]*\d{2}[\s\-]*\d{2}(?!\d)")
# Номера других стран — только с «+» и кодом страны: +998 90 123 45 67, +1 (415) 555-2671.
INTL_PHONE_RE = re.compile(r"(?<![\w+])\+(?!7)[1-9][\d\s\-()]{6,20}\d(?!\d)")
HANDLE_RE = re.compile(r"(?<![\w@./])@[A-Za-z][A-Za-z0-9_]{3,31}\b")
TLDS = ("kz|ru|com|net|org|info|biz|online|site|xyz|top|shop|club|io|me|app|pro|store|link|live|"
        "su|ua|by|uz|kg|test|example|рф|қаз")
DOMAIN_RE = re.compile(r"(?<![\w@/.\-])(?:[a-zа-яё0-9](?:[a-zа-яё0-9\-]*[a-zа-яё0-9])?\.)+(?:%s)(?![\w\-])" % TLDS, re.I | re.U)

# Характерные фразы мошенников: (шаблон, как назвать признак).
MARKERS = [
    (r"код(?:а|у|ом)?\s+из\s+(?:смс|sms)|смс[- ]?код|код\s+подтвержд", "просят код из СМС"),
    (r"безопасн\w+\s+сч[её]т|защищ[её]нн\w+\s+сч[её]т|резервн\w+\s+сч[её]т", "«безопасный счёт»"),
    (r"служб\w+\s+безопасности|сотрудник\w*\s+банка|финмониторинг", "представляются банком или службой безопасности"),
    (r"anydesk|rustdesk|teamviewer|удал[её]нн\w+\s+доступ|установ\w+\s+приложени", "просят установить программу или дать удалённый доступ"),
    (r"предоплат|внес\w+\s+(?:депозит|залог)|оплат\w+\s+(?:пошлин|налог|комисси|доставк|брон)", "требуют предоплату или «налог»"),
    (r"выигра\w+|розыгрыш|приз\b|лотере", "обещают выигрыш"),
    (r"гарантирован\w+\s+доход|пассивн\w+\s+доход|\d+\s*%\s+в\s+(?:день|недел|месяц)|инвестиц", "обещают доход от вложений"),
    (r"оформля\w+\s+кредит|кредит\s+на\s+ваше\s+имя|подозрительн\w+\s+операци", "пугают кредитом или операцией по счёту"),
    (r"попал\w*\s+в\s+(?:дтп|авари)|сменил\w*\s+номер|займи|одолжи|в\s+долг", "просят деньги от имени близкого"),
    (r"срочно|немедленно|в\s+течение\s+\d+\s+минут|иначе\s+(?:заблокир|спиш)", "торопят"),
    (r"никому\s+не\s+(?:говори|сообща)|не\s+клади\w*\s+трубку", "просят никому не рассказывать"),
]
MARKERS = [(re.compile(p, re.I | re.U), label) for p, label in MARKERS]


def luhn(digits):
    """Проверка номера карты по алгоритму Луна."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def extract(text):
    """Находит в тексте телефоны, ссылки, домены, почту, ники и карты.

    Полные реквизиты нужны для точных связей. Ядро проверяет и нормализует
    кандидаты; обычному пользователю значения из базы возвращаются маскированными.
    """
    found = []
    seen = set()

    def add(kind, value, what):
        key = (kind, value if kind in ("bitcoin", "ethereum", "tron") else value.lower())
        if value and key not in seen:
            seen.add(key)
            found.append({"type": kind, "value": value, "what": what})

    rest = text
    for m in URL_RE.finditer(text):
        add("url", m.group().rstrip(".,;:!?)»"), "ссылка")
    rest = URL_RE.sub(" ", rest)
    for m in EMAIL_RE.finditer(rest):
        add("email", m.group().rstrip(".").lower(), "почта")
    rest = EMAIL_RE.sub(" ", rest)
    # Реквизиты убираем до телефонов; контрольные суммы криптоадресов проверяет ядро.
    for pattern, kind, what in [(IBAN_RE, 'iban', 'IBAN Казахстана'), (BITCOIN_RE, 'bitcoin', 'адрес Bitcoin'),
                                (ETHEREUM_RE, 'ethereum', 'адрес Ethereum'), (TRON_RE, 'tron', 'адрес TRON')]:
        for m in pattern.finditer(rest):
            value = m.group()
            if kind == 'iban':
                value = re.sub(r"\s", "", value).upper()
                if not value[4:7].isdigit() or not 2 <= int(value[2:4]) <= 98:
                    continue
                rearranged = value[4:] + value[:4]
                digits = ''.join(c if c.isdigit() else str(ord(c) - ord('A') + 10) for c in rearranged)
                if int(digits) % 97 != 1:
                    continue
            add(kind, value, what)
        rest = pattern.sub(' ', rest)
    # Явный международный телефон с «+» не должен стать картой из-за длинного номера.
    protected = [m.span() for m in INTL_PHONE_RE.finditer(rest)]
    def is_phone(match):
        return any(match.start() < end and match.end() > start for start, end in protected)
    for m in CARD_RE.finditer(rest):
        digits = re.sub(r"\D", "", m.group())
        if not is_phone(m) and not digits.startswith('0') and len(set(digits)) > 1 and luhn(digits):
            add('card', digits, 'банковская карта')
    rest = CARD_RE.sub(lambda m: m.group() if is_phone(m) else ' ', rest)
    for m in PHONE_RE.finditer(rest):
        digits = re.sub(r"\D", "", m.group())
        add("phone", "+7" + digits[-10:], "телефон")
    rest = PHONE_RE.sub(" ", rest)
    for m in INTL_PHONE_RE.finditer(rest):
        digits = re.sub(r"\D", "", m.group())
        if 8 <= len(digits) <= 15:
            add("phone", "+" + digits, "телефон")
    rest = INTL_PHONE_RE.sub(" ", rest)
    for m in HANDLE_RE.finditer(rest):
        add("username", m.group(), "ник в мессенджере")
    for m in DOMAIN_RE.finditer(rest):
        add("domain", m.group().lower(), "сайт")
    return found


def markers(text):
    """Характерные приёмы мошенников, найденные в тексте."""
    out = []
    for pattern, label in MARKERS:
        if pattern.search(text) and label not in out:
            out.append(label)
    return out


# ---------- оценка угрозы по правилам ----------

BAIT_WORDS = ("bank", "secure", "pay", "login", "verify", "support", "wallet", "invest", "profit", "prize",
              "lotto", "delivery", "courier", "kaspi", "halyk", "egov", "банк")


def host_of(kind, value):
    if kind not in ("domain", "url"):
        return None
    v = value.lower().split("://")[-1]
    v = re.split(r"[/?#:]", v)[0]
    return v[4:] if v.startswith("www.") else v


def looks_like_fake(host):
    """Домен похож на подделку: цифра вместо буквы внутри слова или слово-приманка через дефис."""
    name = host.rsplit(".", 1)[0]
    if re.search(r"[a-z][0134][a-z]", name):
        return "в адресе цифра стоит на месте буквы"
    if name.count("-") >= 1 and any(w in name for w in BAIT_WORDS):
        return "в адресе слово-приманка (%s)" % next(w for w in BAIT_WORDS if w in name)
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return "вместо имени сайта — числовой адрес"
    return None


def score(case):
    """Оценка от 0 до 100 и причины. `case` — словарь от ядра:
    title, description, indicators [{type, value}], matches [{confidence}],
    network_size, enrichments {хост: {age_days}}.
    """
    reasons = []
    total = 0

    def add(points, why):
        nonlocal total
        total += points
        reasons.append({"points": points, "text": why})

    text = "%s\n%s" % (case.get("title", ""), case.get("description", ""))
    found = markers(text)
    if found:
        add(min(30, 12 * len(found)), "В тексте приёмы мошенников: " + "; ".join(found))

    hosts = []
    for ind in case.get("indicators", []):
        h = host_of(ind.get("type", ""), ind.get("value", ""))
        if h and h not in hosts:
            hosts.append(h)
    fake = [(h, looks_like_fake(h)) for h in hosts]
    fake = [(h, why) for h, why in fake if why]
    if fake:
        add(20, "Адрес похож на подделку: %s — %s" % fake[0])

    ages = [(h, (case.get("enrichments") or {}).get(h, {}).get("age_days")) for h in hosts]
    ages = [(h, a) for h, a in ages if isinstance(a, (int, float))]
    if ages:
        h, a = min(ages, key=lambda x: x[1])
        if a < 30:
            add(30, "Сайт %s зарегистрирован %d дн. назад: моложе месяца" % (h, a))
        elif a < 180:
            add(15, "Сайт %s зарегистрирован %d дн. назад: моложе полугода" % (h, a))

    matches = case.get("matches", [])
    strong = [m for m in matches if m.get("confidence", 0) >= 0.99]
    if len(strong) >= 3:
        add(20, "Те же признаки ещё в %d инцидентах" % len(strong))
    elif matches:
        add(10, "Есть связи с другими инцидентами: %d" % len(matches))
    if any(0.75 <= m.get("confidence", 0) < 0.99 for m in matches):
        add(10, "У связанных инцидентов домены-двойники")

    net = case.get("network_size") or 0
    if net >= 10:
        add(15, "Входит в сеть из %d инцидентов" % net)
    elif net >= 3:
        add(8, "Входит в сеть из %d инцидентов" % net)

    kinds = {i.get("type") for i in case.get("indicators", [])}
    if any(i.get("type") == "other" and str(i.get("value", "")).startswith("карта") for i in case.get("indicators", [])):
        add(5, "Указана карта для перевода")
    if not kinds:
        reasons.append({"points": 0, "text": "Индикаторов нет: оценка только по тексту"})

    total = max(0, min(100, total))
    level = "high" if total >= 60 else "medium" if total >= 30 else "low"
    return {"score": total, "level": level, "reasons": reasons}


def summarize(net):
    """Описание сети простыми словами. `net`: title, incidents, open,
    indicators [{type, value, degree, betweenness, bridge}], bridges_to [номера сетей].
    Это шаблон, а не вывод ИИ.
    """
    names = {"phone": "телефон", "domain": "домен", "url": "ссылка", "email": "почта", "username": "ник", "other": "признак"}
    parts = ["Сеть из %d инцидентов по схеме «%s», открыто %d." % (net.get("incidents", 0), net.get("title", ""), net.get("open", 0))]
    inds = net.get("indicators", [])
    core = [i for i in inds if i.get("degree", 0) > 1][:3]
    if core:
        parts.append("Сеть держится на общих признаках: " + ", ".join(
            "%s %s (в %d инцидентах)" % (names.get(i["type"], i["type"]), i["value"], i["degree"]) for i in core) + ".")
    hosts = sorted({host_of(i["type"], i["value"]) for i in inds if host_of(i["type"], i["value"])})
    fakes = [h for h in hosts if looks_like_fake(h)]
    if len(hosts) > 1:
        parts.append("Сайтов в сети: %d%s." % (len(hosts), ", похожи на подделку: " + ", ".join(fakes[:3]) if fakes else ""))
    bridges = net.get("bridges_to", [])
    if bridges:
        parts.append("Есть общие признаки с сетями " + ", ".join("#%s" % b for b in bridges[:5])
                     + ": возможно, за ними одни и те же люди.")
    singles = sum(1 for i in inds if i.get("degree", 0) <= 1)
    if singles:
        parts.append("Ещё %d признаков встречаются по одному разу." % singles)
    parts.append("Это совпадение признаков, а не доказательство.")
    return " ".join(parts)
