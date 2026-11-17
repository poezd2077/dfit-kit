#!/usr/bin/env python3
"""Перенос данных из старой базы SQLite (data/tip.db) в PostgreSQL.

Печатает SQL в стандартный вывод; ./run.sh import-sqlite передаёт его в psql.
Переносятся пользователи (с хешами паролей), инциденты, индикаторы, заявки и
журнал. Сессии и реестр сервисов не переносятся: после переезда нужно войти
заново, а сервисы зарегистрируются сами.
"""
import sqlite3
import sys

src = sys.argv[1] if len(sys.argv) > 1 else "data/tip.db"
db = sqlite3.connect(src)


def q(v):
    if v is None:
        return "NULL"
    if isinstance(v, (int, float)):
        return str(v)
    return "'" + str(v).replace("'", "''") + "'"


def ts(v):  # в SQLite время лежало строкой в UTC
    return "NULL" if v is None else q(v + "+00")


def columns(table):
    return [r[1] for r in db.execute("PRAGMA table_info(%s)" % table)]


out = ["BEGIN;"]
has_email = "email" in columns("users")
for r in db.execute("SELECT id, username, %s, password_hash, role, created_at FROM users ORDER BY id"
                    % ("email" if has_email else "NULL")):
    role = "investigator" if r[4] == "analyst" else r[4]
    out.append("INSERT INTO users (id, username, email, password_hash, role, created_at) VALUES (%s, %s, %s, %s, %s, %s);"
               % (q(r[0]), q(r[1]), q(r[2]), q(r[3]), q(role), ts(r[5])))

if "requests" in [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
    for r in db.execute("SELECT id, title, description, indicators, status, created_by, created_at, reviewed_by, "
                        "reviewed_at, incident_id, comment FROM requests ORDER BY id"):
        out.append("INSERT INTO requests (id, title, description, indicators, status, created_by, created_at, "
                   "reviewed_by, reviewed_at, incident_id, comment) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);"
                   % (q(r[0]), q(r[1]), q(r[2]), q(r[3]), q(r[4]), q(r[5]), ts(r[6]), q(r[7]), ts(r[8]), q(r[9]), q(r[10])))

has_request = "request_id" in columns("incidents")
for r in db.execute("SELECT id, title, description, status, created_by, created_at, %s FROM incidents ORDER BY id"
                    % ("request_id" if has_request else "NULL")):
    out.append("INSERT INTO incidents (id, title, description, status, created_by, created_at, request_id) "
               "VALUES (%s, %s, %s, %s, %s, %s, %s);" % (q(r[0]), q(r[1]), q(r[2]), q(r[3]), q(r[4]), ts(r[5]), q(r[6])))

for r in db.execute("SELECT id, incident_id, type, value, hash FROM indicators ORDER BY id"):
    out.append("INSERT INTO indicators (id, incident_id, type, value, hash) VALUES (%s, %s, %s, %s, %s);"
               % tuple(q(x) for x in r))

for r in db.execute("SELECT id, user_id, action, details, created_at FROM audit_log ORDER BY id"):
    out.append("INSERT INTO audit_log (id, user_id, action, details, created_at) VALUES (%s, %s, %s, %s, %s);"
               % (q(r[0]), q(r[1]), q(r[2]), q(r[3]), ts(r[4])))

# Счётчики номеров должны продолжаться после перенесённых записей.
for table in ("users", "requests", "incidents", "indicators", "audit_log"):
    out.append("SELECT setval(pg_get_serial_sequence('%s', 'id'), COALESCE((SELECT MAX(id) FROM %s), 1));" % (table, table))
out.append("COMMIT;")
print("\n".join(out))
