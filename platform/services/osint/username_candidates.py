"""Варианты ников для проверки через Maigret — по username-generation-guide (soxoj, vendor/username_generation).

* из ФИО — схемы generate_by_real_info.py (MIT, pixelbubble): имяфамилия, фамилияимя, ифамилия, фамилия…
  с транслитерацией кириллицы и разделителями «.» и «_»;
* из ника — transform_username.py (Apache-2.0) с правилами impersonation (l↔I↔1, 0↔O, rn↔m, пропуск буквы:
  так делают аккаунты-двойники) и printable-leetspeak (a→4, o→0 …).

Без сети: только строит строки. Проверять варианты — Maigret по кнопке.
"""
import re
from pathlib import Path

from username_generation.transform_username import load_rules, process_rules

RULES = Path(__file__).resolve().parent / "vendor" / "username_generation" / "rules"
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-]{1,63}$")
MAX_CANDIDATES = 40

# Транслитерация кириллицы (русский и казахский) — как пишут в логинах, без диакритики.
TRANSLIT = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh", "з": "z", "и": "i", "й": "y",
    "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f",
    "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
    "ә": "a", "ғ": "g", "қ": "k", "ң": "n", "ө": "o", "ұ": "u", "ү": "u", "һ": "h", "і": "i",
}
# Частые альтернативы: «kh» пишут и как «h», «y» в начале — как «i»/«j».
ALT = [("kh", "h"), ("zh", "j"), ("yu", "iu"), ("ya", "ia")]


def translit(word):
    return "".join(TRANSLIT.get(c, c) for c in word.lower())


def _clean(parts):
    return [re.sub(r"[^a-z0-9]", "", p) for p in parts if re.sub(r"[^a-z0-9]", "", p)]


def from_name(full_name):
    """ФИО → варианты ников. Порядок в ФИО: фамилия, имя, отчество (как хранит платформа)."""
    words = _clean(translit(w) for w in full_name.replace("-", " ").split())
    if len(words) < 2:
        return []
    last, first = words[0], words[1]
    middle = words[2] if len(words) > 2 else ""
    out = []

    def add(u, how):
        if USERNAME_RE.match(u) and u not in [c["username"] for c in out]:
            out.append({"username": u, "how": how})

    # Схемы generate_by_real_info.py (без года рождения и индекса — их в платформе нет).
    for sep in ("", ".", "_"):
        add(first + sep + last, "имя%sфамилия" % sep)
        add(last + sep + first, "фамилия%sимя" % sep)
        add(first[:1] + sep + last, "и%sфамилия" % sep)
        add(last + sep + first[:1], "фамилия%sи" % sep)
    add(last, "фамилия")
    if middle:
        add(first[:1] + middle[:1] + last, "иофамилия")
        add(last + first[:1] + middle[:1], "фамилияио")
    # Другая транслитерация тех же имён (kh/h, zh/j…).
    for c in list(out):
        u = c["username"]
        for a, b in ALT:
            if a in u:
                add(u.replace(a, b), c["how"] + ", вариант транслитерации")
    return out[:MAX_CANDIDATES]


def from_username(nick):
    """Ник → похожие ники: двойники (impersonation) и leetspeak. Сам ник в список не входит."""
    nick = nick.strip().lstrip("@").lower()
    out = []
    for rule_file, how, limit in (("impersonation.rule", "двойник (подмена или пропуск символа)", 25),
                                  ("printable-leetspeak.rule", "leetspeak (буквы → цифры)", 15)):
        rules = list(load_rules(str(RULES / rule_file)))
        found = sorted(process_rules({nick}, rules) - {nick}, key=lambda u: (_distance(nick, u), u))
        n = 0
        for u in found:
            # Правила подставляют и заглавную «I» вместо «l»/«1». Ники на сайтах почти всегда без учёта
            # регистра, а в нижнем регистре «i» уже не двойник — такие варианты пропускаем.
            if u != u.lower():
                continue
            if n >= limit or not USERNAME_RE.match(u) or u == nick or u in [c["username"] for c in out]:
                continue
            out.append({"username": u, "how": how})
            n += 1
    return out[:MAX_CANDIDATES]


def _distance(a, b):
    """Сколько позиций отличается — сначала самые похожие варианты."""
    return abs(len(a) - len(b)) + sum(x != y for x, y in zip(a, b))


def candidates(kind, value):
    if kind == "name":
        return from_name(value)
    if kind == "username":
        return from_username(value)
    raise ValueError("варианты ников строятся из ФИО или ника")
