#!/usr/bin/env bash
# Запуск платформы. Открыть: http://127.0.0.1:8080
#   ./run.sh               — рабочая база (PostgreSQL, база tip)
#   ./run.sh demo [N]      — отдельная база tip_demo с тестовыми данными (N инцидентов, по умолчанию 1200)
#   ./run.sh demo-reset    — удалить демо-базу, чтобы сгенерировать её заново
#   ./run.sh core          — только ядро, без сервисов
#   ./run.sh test [...]    — все тесты (на отдельной базе tip_test)
#   ./run.sh docker        — вся платформа в контейнерах (docker compose)
#   ./run.sh import-sqlite [файл] — перенести данные из старой базы SQLite (по умолчанию data/tip.db)
#   ./run.sh set-password <логин> — новый пароль учётной записи (спросит пароль)
#   ./run.sh stop          — остановить PostgreSQL
set -e
cd "$(dirname "$0")"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
mode="${1:-run}"

rand() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# .env: пароль базы, токен сервисов, почта админа. Создаётся один раз.
if [ ! -f .env ]; then
  admin=""
  [ -f config.env ] && admin="$(grep '^TIP_ADMIN_EMAIL=' config.env | cut -d= -f2-)"
  {
    echo "# Создан ./run.sh. В git не попадает."
    echo "TIP_DB_PASSWORD=$(rand)"
    echo "TIP_DB_PORT=5433"
    echo "TIP_SERVICE_TOKEN=$(rand)"
    echo "TIP_ADMIN_EMAIL=$admin"
  } > .env
  chmod 600 .env
  echo "Создан файл .env с новым паролем базы."
fi
set -a; . ./.env; set +a

# Docker без повторного входа в систему: если группа docker ещё не применилась, идём через sg.
dc() {
  if docker info >/dev/null 2>&1; then docker compose "$@"
  else sg docker -c "docker compose $(printf '%q ' "$@")"
  fi
}
psql_db() { dc exec -T db psql -v ON_ERROR_STOP=1 -q -U tip -d "$@"; }
db_url() { echo "postgres://tip:${TIP_DB_PASSWORD}@127.0.0.1:${TIP_DB_PORT:-5433}/$1"; }
ensure_db() {  # создать базу, если её ещё нет
  [ "$(psql_db tip -tAc "SELECT 1 FROM pg_database WHERE datname='$1'")" = "1" ] || psql_db tip -c "CREATE DATABASE $1"
}

case "$mode" in
  stop) dc stop; exit 0 ;;
  docker) shift; exec_args=("$@"); dc --profile app up --build "${exec_args[@]}"; exit 0 ;;
esac

dc up -d --wait db >/dev/null
echo "PostgreSQL работает (127.0.0.1:${TIP_DB_PORT:-5433})."

case "$mode" in
  demo-reset)
    psql_db tip -c "DROP DATABASE IF EXISTS tip_demo"
    echo "Демо-база удалена. Создать заново: ./run.sh demo"; exit 0 ;;
  test)
    shift
    psql_db tip -c "DROP DATABASE IF EXISTS tip_test" -c "CREATE DATABASE tip_test"
    TIP_TEST_DATABASE_URL="$(db_url tip_test)" cargo test "$@"
    (cd services/analyzer && python3 -B -m unittest -q test_analysis)
    (cd frontend && { [ -d node_modules ] || npm ci --no-fund --no-audit; } && npm run typecheck && npm test); exit $? ;;
  import-sqlite)
    src="${2:-data/tip.db}"
    [ -f "$src" ] || { echo "Нет файла $src"; exit 1; }
    cargo build --release -p tip-core
    TIP_DATABASE_URL="$(db_url tip)" target/release/tip-core migrate >/dev/null
    if [ "$(psql_db tip -tAc "SELECT COUNT(*) FROM users")" != "0" ]; then
      echo "В базе PostgreSQL уже есть пользователи — перенос отменён, чтобы ничего не затереть."; exit 1
    fi
    python3 scripts/sqlite_to_postgres.py "$src" | psql_db tip >/dev/null
    echo "Перенесено из $src: пользователей $(psql_db tip -tAc "SELECT COUNT(*) FROM users"), инцидентов $(psql_db tip -tAc "SELECT COUNT(*) FROM incidents"), заявок $(psql_db tip -tAc "SELECT COUNT(*) FROM requests")."
    exit 0 ;;
  set-password)
    [ -n "$2" ] || { echo "Использование: ./run.sh set-password <логин или почта>"; exit 2; }
    cargo build --release -p tip-core
    read -r -s -p "Новый пароль для $2: " pw; echo
    printf '%s\n' "$pw" | TIP_DATABASE_URL="$(db_url tip)" target/release/tip-core set-password "$2"; exit $? ;;
esac

cargo build --release
BIN=target/release

# Веб-клиент: собираем, если сборки ещё нет или исходники новее неё.
if [ ! -d frontend/node_modules ]; then (cd frontend && npm ci --no-fund --no-audit); fi
if [ ! -f frontend/dist/index.html ] || [ -n "$(find frontend/src frontend/index.html frontend/package.json -newer frontend/dist/index.html -print -quit)" ]; then
  (cd frontend && npm run build)
fi

if [ "$mode" = "demo" ]; then
  ensure_db tip_demo
  export TIP_DATABASE_URL="$(db_url tip_demo)" TIP_ADMIN_EMAIL=admin@tip-demo.test
else
  export TIP_DATABASE_URL="$(db_url tip)"
fi
# Для запуска без контейнеров токен сервисов новый на каждый запуск.
export TIP_SERVICE_TOKEN="$(rand)"

pids=()
trap 'kill "${pids[@]}" 2>/dev/null' EXIT
if [ "$mode" != "core" ]; then
  "$BIN/tip-hash-service" & pids+=($!)
  "$BIN/tip-search-service" & pids+=($!)
  "$BIN/tip-graph-service" & pids+=($!)
  python3 services/analyzer/service.py & pids+=($!)
fi

if [ "$mode" = "demo" ]; then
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
