#!/usr/bin/env python3
"""Тестовые данные для демо-режима.

Генерирует «сети» мошенников: у каждой сети свои телефоны, домены и их
двойники (examp1e, exampel), почта, ники в мессенджерах, карты. Инциденты одной
сети делят признаки, поэтому платформа должна их связать. Часть инцидентов —
мосты между сетями, часть — одиночные случаи без связей. Есть следователи,
пользователи и сотни заявок в разных состояниях.

Всё вымышленное: домены только в зарезервированных зонах .test и .example
(настоящих сайтов там нет), телефоны случайные из +7 700 0xx xx xx, карты —
только маски. Данные идут через API ядра, как от обычных людей.

Запуск: ./run.sh demo [число инцидентов]   (по умолчанию 1200)
Вручную: python3 scripts/seed_demo.py --incidents 1200 --core http://127.0.0.1:8080
В рабочую базу от имени своего админа:
  python3 scripts/seed_demo.py --admin <логин>   (пароль спросит или возьмёт из TIP_SEED_ADMIN_PASSWORD)
"""
import argparse
import getpass
import os
import json
import math
import random
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

# Учётные записи только для демо-базы data/demo.db. В рабочей базе их нет.
# Пароль у всех один. Почта админа должна совпадать с TIP_ADMIN_EMAIL в run.sh.
DEMO_PASSWORD = "demo-password-123"
ACCOUNTS = [  # логин, почта, роль — их удобно вводить руками
    ("demo", "admin@tip-demo.test", "admin"),
    ("sledovatel", "sledovatel@tip-demo.test", "investigator"),
    ("citizen", "citizen@tip-demo.test", "user"),
]
INVESTIGATORS = ["ivanova", "akhmetov", "petrov", "sarsenova", "kim"]
CITIZEN_NAMES = ["aidar", "dana", "ruslan", "alina", "timur", "madina", "arman", "zhanna", "erlan", "saule",
                 "nurlan", "aigerim", "daniyar", "kamila", "bauyrzhan", "asel", "marat", "gulnar", "yerzhan",
                 "dinara", "sergey", "olga", "maksim", "elena", "askar", "zarina", "ilyas", "aruzhan", "bekzat", "tomiris"]

rnd = random.Random(42)  # одинаковые данные при каждом запуске
API = "http://127.0.0.1:8080/api/v1"

# ---------- категории схем ----------

CATEGORIES = [
    {
        "key": "bank", "share": 0.20,
        "words": ["secure-bank", "bank-help", "safe-account", "bank-support", "antifraud-bank", "card-protect"],
        "titles": ["Звонок «службы безопасности банка»", "Просили код из СМС", "Звонок о «подозрительной операции»",
                   "Перевод на «безопасный счёт»", "Звонок от «сотрудника банка»", "Просили установить приложение",
                   "«Оформляют кредит на ваше имя»", "Звонок из «финмониторинга»"],
        "descr": ["Звонящий знал ФИО и последние цифры карты, просил назвать код из СМС.",
                  "Убеждали перевести деньги на «защищённый счёт», пока «идёт проверка».",
                  "Прислали ссылку на «приложение банка» для «защиты счёта».",
                  "Сказали, что на меня оформляют кредит, нужно срочно его «отменить».",
                  "Перевели на «сотрудника полиции», который подтвердил слова «банка».", ""],
        "handle": None, "path": "/app/download",
    },
    {
        "key": "delivery", "share": 0.18,
        "words": ["shop-delivery", "parcel-track", "post-pay", "market-deal", "safe-deal", "courier-pay"],
        "titles": ["Ссылка на оплату доставки", "Покупатель прислал ссылку", "СМС о посылке",
                   "«Безопасная сделка» по ссылке", "Фишинговая страница доставки", "Оплата «таможенной пошлины»"],
        "descr": ["Покупатель с сайта объявлений прислал ссылку «для получения денег».",
                  "СМС: посылка задержана, оплатите пошлину.", "Страница просила полные данные карты и код.",
                  "После ввода карты списали деньги вместо зачисления.", ""],
        "handle": None, "path": "/pay?order=",
    },
    {
        "key": "invest", "share": 0.14,
        "words": ["invest-top", "crypto-profit", "smart-trade", "gold-invest", "profit-hub", "neo-broker"],
        "titles": ["Инвестиционная платформа", "«Брокер» в мессенджере", "Обещали 30% в месяц",
                   "Не дают вывести деньги", "Реклама «пассивного дохода»", "«Криптобиржа» с гарантией"],
        "descr": ["Сначала дали вывести небольшую сумму, потом заблокировали счёт.",
                  "Куратор в мессенджере просил пополнить баланс для «разблокировки».",
                  "Для вывода прибыли требуют оплатить «налог» и «страховку».", ""],
        "handle": "invest", "path": "/cabinet",
    },
    {
        "key": "prize", "share": 0.08,
        "words": ["win-lotto", "lucky-prize", "super-draw", "gift-center"],
        "titles": ["Письмо о выигрыше", "«Вы выиграли автомобиль»", "Оплатить «налог на приз»", "Розыгрыш в соцсети"],
        "descr": ["Для получения приза просили оплатить налог и доставку.",
                  "Аккаунт-двойник известного блогера объявил меня победителем.", ""],
        "handle": "prize", "path": "/claim?id=",
    },
    {
        "key": "rent", "share": 0.10,
        "words": ["flat-rent", "daily-home", "rent-now"],
        "titles": ["Квартира посуточно, предоплата", "Объявление об аренде", "Хозяин «за границей»", "Бронь через «сайт»"],
        "descr": ["После предоплаты арендодатель перестал отвечать.", "Фото квартиры взяты с другого сайта.",
                  "Попросили оплатить бронь по ссылке на «сайт бронирования».", ""],
        "handle": None, "path": "/booking/",
    },
    {
        "key": "job", "share": 0.12,
        "words": ["job-remote", "easy-work", "task-pay", "hr-online"],
        "titles": ["Работа «лайки за деньги»", "Вакансия с оплатой обучения", "Задания в мессенджере",
                   "«Работа на дому» с депозитом", "Оплата за отзывы"],
        "descr": ["Сначала платили за задания, потом попросили внести депозит.",
                  "Чтобы получить работу, нужно оплатить «обучение» и «пропуск».", ""],
        "handle": "hr", "path": "/tasks",
    },
    {
        "key": "relative", "share": 0.10,
        "words": ["help-family", "urgent-help"],
        "titles": ["«Сын попал в ДТП»", "Звонок от «родственника»", "Взлом аккаунта друга, просят в долг",
                   "«Мама, я сменил номер»"],
        "descr": ["Звонили ночью, плакали в трубку, просили срочно перевести деньги.",
                  "С аккаунта друга пришло сообщение с просьбой занять до завтра.", ""],
        "handle": "friend", "path": None,
    },
    {
        "key": "operator", "share": 0.08,
        "words": ["mobile-care", "sim-update", "esim-help"],
        "titles": ["Звонок от «оператора связи»", "«Срок действия SIM-карты истекает»", "Продление договора по ссылке"],
        "descr": ["Попросили продиктовать код для «продления договора».",
                  "После звонка потерял доступ к номеру и банковскому приложению.", ""],
        "handle": None, "path": "/renew",
    },
]

ZONES = [".test", ".example"]
SUB = {"l": "1", "o": "0", "i": "l", "e": "3", "a": "4", "s": "5"}


def typo(word):
    """Двойник домена: замена похожей буквы, пропуск, повтор или перестановка."""
    for _ in range(10):
        w = list(word)
        i = rnd.randrange(len(w))
        kind = rnd.choice(["sub", "sub", "drop", "double", "swap"])
        if kind == "sub" and w[i] in SUB:
            w[i] = SUB[w[i]]
        elif kind == "drop" and w[i] != "-":
            del w[i]
        elif kind == "double" and w[i] != "-":
            w.insert(i, w[i])
        elif kind == "swap" and i + 1 < len(w) and "-" not in (w[i], w[i + 1]):
            w[i], w[i + 1] = w[i + 1], w[i]
        new = "".join(w)
        if new != word and not new.startswith("-") and not new.endswith("-"):
            return new
    return word + "s"


def phone():
    return "+7 700 %03d %02d %02d" % (rnd.randint(0, 99), rnd.randint(0, 99), rnd.randint(0, 99))


def card():
    return "карта 4400 **** %04d" % rnd.randint(0, 9999)


def make_ring(n, cat):
    """Одна сеть мошенников: набор признаков, которые повторяются в её инцидентах."""
    base = rnd.choice(cat["words"]) + "-" + str(rnd.randint(1, 99))
    zone = rnd.choice(ZONES)
    domains = [base + zone] + [typo(base) + zone for _ in range(rnd.randint(1, 3))]
    shared = [("domain", d) for d in domains]
    shared += [("phone", phone()) for _ in range(rnd.randint(1, 4))]
    if cat["path"]:
        d = rnd.choice(domains)
        tail = str(rnd.randint(100, 9999)) if cat["path"].endswith(("=", "/")) else ""
        shared.append(("url", "https://" + d + cat["path"] + tail))
    if rnd.random() < 0.6:
        shared.append(("email", rnd.choice(["support", "info", "manager", "help", "admin"]) + "@" + domains[0]))
    if cat["handle"]:
        shared.append(("username", "%s_%s_%d" % (cat["handle"], cat["key"], n)))
    if rnd.random() < 0.4:
        shared.append(("other", card()))
    return {"id": n, "cat": cat, "shared": shared}


def pick_category():
    x, acc = rnd.random(), 0.0
    for cat in CATEGORIES:
        acc += cat["share"]
        if x <= acc:
            return cat
    return CATEGORIES[-1]


def ring_sizes(total, rings):
    """Размеры сетей с длинным хвостом: несколько крупных, много мелких."""
    weights = [1 / (i + 1) ** 0.75 for i in range(rings)]
    scale = total / sum(weights)
    return [max(2, int(math.ceil(w * scale))) for w in weights]


def case_from_ring(ring, rings):
    cat = ring["cat"]
    k = rnd.randint(1, min(3, len(ring["shared"])))
    inds = rnd.sample(ring["shared"], k)
    if rnd.random() < 0.5:
        inds.append(("phone", phone()))  # свой номер жертвы-свидетеля или случайный звонок
    if rnd.random() < 0.015:  # мост: та же группа работает и в другой схеме
        other = rnd.choice(rings)
        if other is not ring:
            inds.append(rnd.choice(other["shared"]))
    title = rnd.choice(cat["titles"])
    return {"title": title, "description": rnd.choice(cat["descr"]),
            "indicators": [{"type": t, "value": v} for t, v in dict.fromkeys(inds)]}


def single_case():
    cat = pick_category()
    kinds = rnd.choice([["phone"], ["domain"], ["email"], ["phone", "domain"], ["other"], []])
    inds = []
    for k in kinds:
        word = "%s-%d%s" % (rnd.choice(["site", "page", "shop", "promo", "info"]), rnd.randint(1000, 99999), rnd.choice(ZONES))
        inds.append({"phone": ("phone", phone()), "domain": ("domain", word),
                     "email": ("email", "mail%d@%s" % (rnd.randint(1, 9999), word)),
                     "other": ("username", "user_%d" % rnd.randint(10000, 99999))}[k])
    return {"title": rnd.choice(cat["titles"]), "description": rnd.choice(cat["descr"]),
            "indicators": [{"type": t, "value": v} for t, v in inds]}


# ---------- API ----------

def call(method, path, body=None, token=None):
    req = urllib.request.Request(API + path, method=method)
    req.add_header("content-type", "application/json")
    if token:
        req.add_header("authorization", "Bearer " + token)
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, data, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(1)


def login(username, password=DEMO_PASSWORD):
    status, r = call("POST", "/auth/login", {"username": username, "password": password})
    if status != 200:
        sys.exit("Не удалось войти как %s: %s" % (username, r.get("error", {}).get("message")))
    return r["token"], r["user"]


def progress(label, done, total):
    if done == total or done % 100 == 0:
        print("  %s: %d/%d" % (label, done, total), flush=True)


def main():
    global API
    ap = argparse.ArgumentParser(description="Тестовые данные для демо-базы")
    ap.add_argument("--incidents", type=int, default=1200, help="сколько инцидентов создать (по умолчанию 1200)")
    ap.add_argument("--core", default="http://127.0.0.1:8080", help="адрес ядра")
    ap.add_argument("--admin", help="войти своим админом вместо demo (для рабочей базы)")
    args = ap.parse_args()
    API = args.core.rstrip("/") + "/api/v1"
    total = max(10, args.incidents)

    status, _ = call("GET", "/health")
    if status != 200:
        sys.exit("Ядро не отвечает по адресу " + args.core)

    # Учётные записи.
    people = [a for a in ACCOUNTS if not (args.admin and a[2] == "admin")]
    people += [(n, n + "@tip-demo.test", "investigator") for n in INVESTIGATORS]
    citizens_n = max(5, min(len(CITIZEN_NAMES), total // 40))
    people += [(n, n + "@tip-demo.test", "user") for n in CITIZEN_NAMES[:citizens_n]]
    for username, email, _ in people:
        call("POST", "/auth/register", {"username": username, "email": email, "password": DEMO_PASSWORD})
    if args.admin:
        password = os.environ.get("TIP_SEED_ADMIN_PASSWORD") or getpass.getpass("Пароль админа %s: " % args.admin)
        admin, admin_user = login(args.admin, password)
        if admin_user["role"] != "admin":
            sys.exit("Учётная запись %s не администратор" % args.admin)
    else:
        admin, admin_user = login("demo")
        if admin_user["role"] != "admin":
            sys.exit("Учётная запись demo не стала админом: проверьте TIP_ADMIN_EMAIL=admin@tip-demo.test")

    status, r = call("GET", "/incidents", token=admin)
    if r.get("incidents") and not args.admin:  # в рабочую базу добавляем к тому, что есть
        print("В базе уже есть инциденты (%d) — тестовые данные не добавлены." % len(r["incidents"]))
        print("Чтобы сгенерировать заново: ./run.sh demo-reset, затем ./run.sh demo")
        return

    _, users = call("GET", "/users", token=admin)
    ids = {u["username"]: u["id"] for u in users["users"]}
    for username, _, role in people:
        if role == "investigator" and username in ids:
            call("PATCH", "/users/%d" % ids[username], {"role": role}, token=admin)
    investigators = [login(u)[0] for u, _, role in people if role == "investigator"]
    citizens = [login(u)[0] for u, _, role in people if role == "user"]
    print("Учётных записей: %d (следователей %d, пользователей %d)" % (len(people), len(investigators), len(citizens)))

    # Сети и инциденты.
    singles = int(total * 0.18)
    rings_n = max(3, total // 28)
    rings = [make_ring(n, pick_category()) for n in range(rings_n)]
    sizes = ring_sizes(total - singles, rings_n)
    cases = [case_from_ring(ring, rings) for ring, size in zip(rings, sizes) for _ in range(size)]
    cases = cases[: total - singles] + [single_case() for _ in range(singles)]
    rnd.shuffle(cases)
    plan = [(c, rnd.choice(investigators), rnd.random() < 0.3) for c in cases]
    print("Сетей мошенников: %d (крупнейшая — %d инцидентов), одиночных случаев: %d" % (rings_n, max(sizes), singles))

    def create(item):
        case, token, close = item
        status, r = call("POST", "/incidents", case, token=token)
        if status != 201:
            return "Пропущен «%s»: %s" % (case["title"], r.get("error", {}).get("message"))
        if close:
            call("PATCH", "/incidents/%d" % r["incident_id"], {"status": "closed"}, token=token)
        return None

    started = time.time()
    errors = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for n, err in enumerate(pool.map(create, plan), 1):
            if err:
                errors.append(err)
            progress("инциденты", n, len(plan))
    for e in errors[:5]:
        print("  " + e)

    # Заявки: часть уже рассмотрена, часть ждёт следователя.
    req_total = max(10, total // 5)
    req_plan = []
    for _ in range(req_total):
        if rnd.random() < 0.75:
            ring = rnd.choice(rings)
            body = case_from_ring(ring, rings)
            title = body["title"]
            # «Звонок…» → «Заявка: звонок…», но «СМС…» и «Мама…» в кавычках не трогаем.
            if len(title) > 1 and title[0].isalpha() and title[1].islower():
                title = title[0].lower() + title[1:]
            body["title"] = "Заявка: " + title
        else:
            body = single_case()
        x = rnd.random()
        action = "accept" if x < 0.4 else "reject" if x < 0.6 else None
        req_plan.append((body, rnd.choice(citizens), rnd.choice(investigators), action))

    reasons = ["Недостаточно сведений: нет номера, сайта или почты.", "Повтор уже принятой заявки.",
               "Не похоже на мошенничество: обычная реклама.", "Обратитесь в банк напрямую, это спор по покупке."]

    def submit(item):
        body, citizen, inv, action = item
        status, r = call("POST", "/requests", body, token=citizen)
        if status != 201:
            return "Заявка не создана: %s" % r.get("error", {}).get("message")
        if action == "accept":
            call("POST", "/requests/%d/accept" % r["request_id"], token=inv)
        elif action == "reject":
            call("POST", "/requests/%d/reject" % r["request_id"], {"comment": rnd.choice(reasons)}, token=inv)
        return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        for n, err in enumerate(pool.map(submit, req_plan), 1):
            if err:
                errors.append(err)
            progress("заявки", n, len(req_plan))

    status, s = call("GET", "/stats", token=admin)
    print("Готово за %.0f с: инцидентов %d (открыто %d), уникальных индикаторов %d, связанных пар %d, заявок в очереди %d."
          % (time.time() - started, s["incidents"], s["open"], s["indicators"], s["links"], s["pending_requests"]))
    if errors:
        print("Ошибок: %d" % len(errors))
    who = args.admin or "demo"
    print("Вход: %s (админ), sledovatel (следователь), citizen (пользователь). Пароль тестовых учёток — в scripts/seed_demo.py" % who)


if __name__ == "__main__":
    main()
