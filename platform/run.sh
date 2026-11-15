#!/usr/bin/env bash
# Сборка и запуск ядра с микросервисами. Открыть: http://127.0.0.1:8080
#   ./run.sh        — рабочая база data/tip.db
#   ./run.sh demo   — отдельная база data/demo.db с тестовыми данными
#   ./run.sh demo 300 — то же, но 300 инцидентов вместо 1200
#   ./run.sh core   — только ядро, без сервисов
set -e
cd "$(dirname "$0")"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
cargo build --release
BIN=target/release

# Общий токен ядра и сервисов: новый на каждый запуск, если не задан свой.
export TIP_SERVICE_TOKEN="${TIP_SERVICE_TOKEN:-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')}"

# Почта администратора: рабочая — из config.env (в git не попадает), в демо — своя.
if [ "$1" = "demo" ]; then
  export TIP_DB=data/demo.db TIP_ADMIN_EMAIL=admin@tip-demo.test
elif [ -f config.env ]; then
  set -a; . ./config.env; set +a
fi

pids=()
trap 'kill "${pids[@]}" 2>/dev/null' EXIT
if [ "$1" != "core" ]; then
  "$BIN/tip-hash-service" & pids+=($!)
  "$BIN/tip-search-service" & pids+=($!)
fi

if [ "$1" = "demo" ]; then
  "$BIN/tip-core" & core=$!; pids+=($core)
  for _ in $(seq 50); do
    curl -sf http://127.0.0.1:8080/api/v1/health >/dev/null 2>&1 && break
    sleep 0.2
  done
  sleep 4  # сервисы повторяют регистрацию раз в 3 секунды
  python3 scripts/seed_demo.py --incidents "${2:-1200}" || echo "тестовые данные не добавлены"
  wait "$core"
else
  "$BIN/tip-core"
fi
