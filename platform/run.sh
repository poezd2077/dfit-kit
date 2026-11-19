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
#   ./run.sh backup [база] — резервная копия базы (по умолчанию tip) в папку backups/
#   ./run.sh restore <файл> [база] — восстановить базу из копии (заменяет её содержимое)
#   ./run.sh prod          — всё в контейнерах за Caddy с HTTPS (нужен TIP_DOMAIN в .env)
#   ./run.sh searxng       — поднять свой поисковик SearXNG для поиска упоминаний номеров (один раз)
#   ./run.sh certstream    — один раз: свой поток новых сертификатов для Collector Service (много трафика)
#   ./run.sh stop          — остановить PostgreSQL, SearXNG и certstream
set -e
cd "$(dirname "$0")"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
mode="${1:-run}"

rand() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# Python-сервисы с зависимостями (OSINT, Collector) живут каждый в своём окружении services/<имя>/.venv.
# Ставится один раз и обновляется, когда меняется requirements.txt. Не вышло — платформа работает без сервиса.
OSINT_PY=services/osint/.venv/bin/python
COLLECTOR_PY=services/collector/.venv/bin/python
py_env() {
  local dir=services/$1 py=services/$1/.venv/bin/python stamp=services/$1/.venv/.requirements
  if [ -x "$py" ] && cmp -s "$dir/requirements.txt" "$stamp"; then return 0; fi
  echo "Готовлю окружение services/$1…"
  if command -v uv >/dev/null; then
    uv venv -q --allow-existing "$dir/.venv" && uv pip install -q --python "$py" -r "$dir/requirements.txt"
  else
    python3 -m venv "$dir/.venv" && "$py" -m pip install -q -r "$dir/requirements.txt"
  fi && cp "$dir/requirements.txt" "$stamp"
}
osint_env() { py_env osint; }
# Maigret (проверка ников) — в отдельном окружении services/osint/.venv-maigret: ~190 МБ зависимостей.
maigret_env() {
  local dir=services/osint py=services/osint/.venv-maigret/bin/python stamp=services/osint/.venv-maigret/.requirements
  if [ -x "$py" ] && cmp -s "$dir/requirements-maigret.txt" "$stamp"; then return 0; fi
  echo "Ставлю Maigret для проверки ников (один раз, ~190 МБ)…"
  if command -v uv >/dev/null; then
    uv venv -q --allow-existing "$dir/.venv-maigret" && uv pip install -q --python "$py" -r "$dir/requirements-maigret.txt"
  else
    python3 -m venv "$dir/.venv-maigret" && "$py" -m pip install -q -r "$dir/requirements-maigret.txt"
  fi && cp "$dir/requirements-maigret.txt" "$stamp"
}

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
  stop) dc --profile searxng --profile certstream stop; exit 0 ;;
  certstream)
    # Свой certstream-server-go: читает журналы сертификатов и отдаёт поток новых доменов.
    grep -q '^COLLECTOR_CERTSTREAM_URL=' .env || echo "COLLECTOR_CERTSTREAM_URL=ws://127.0.0.1:${CERTSTREAM_PORT:-8091}/domains-only" >> .env
    grep -q '^COLLECTOR_CERTSTREAM_URL_DOCKER=' .env || echo "COLLECTOR_CERTSTREAM_URL_DOCKER=ws://certstream:8080/domains-only" >> .env
    set -a; . ./.env; set +a
    dc --profile certstream up -d certstream
    echo "certstream запущен: $COLLECTOR_CERTSTREAM_URL. Перезапустите ./run.sh — Collector Service начнёт следить за новыми доменами."
    exit 0 ;;
  searxng)
    # Свой SearXNG: ключ и адреса пишутся в .env один раз, дальше ./run.sh поднимает его сам.
    grep -q '^SEARXNG_SECRET=' .env || echo "SEARXNG_SECRET=$(rand)" >> .env
    grep -q '^OSINT_SEARXNG_URL=' .env || echo "OSINT_SEARXNG_URL=http://127.0.0.1:${SEARXNG_PORT:-8888}" >> .env
    grep -q '^OSINT_SEARXNG_URL_DOCKER=' .env || echo "OSINT_SEARXNG_URL_DOCKER=http://searxng:8080" >> .env
    set -a; . ./.env; set +a
    dc --profile searxng up -d searxng
    for _ in $(seq 60); do curl -sf "$OSINT_SEARXNG_URL/healthz" >/dev/null 2>&1 && break; sleep 1; done
    curl -sf "$OSINT_SEARXNG_URL/healthz" >/dev/null && echo "SearXNG работает: $OSINT_SEARXNG_URL. Перезапустите ./run.sh — OSINT Service начнёт искать упоминания." \
      || { echo "SearXNG не ответил: docker compose logs searxng"; exit 1; }
    exit 0 ;;
  prod)
    [ -n "$TIP_DOMAIN" ] || { echo "Впишите в .env строку TIP_DOMAIN=ваш.домен (для пробы на этом компьютере — localhost)"; exit 2; }
    shift
    dc -f docker-compose.yml -f docker-compose.prod.yml --profile app up --build -d "$@"
    echo "Платформа запущена: https://$TIP_DOMAIN${TIP_HTTPS_PORT:+:$TIP_HTTPS_PORT}"
    exit 0 ;;
  docker)
    shift; profiles=(--profile app); [ -n "$OSINT_SEARXNG_URL_DOCKER" ] && profiles+=(--profile searxng)
    [ -n "$COLLECTOR_CERTSTREAM_URL_DOCKER" ] && profiles+=(--profile certstream)
    dc "${profiles[@]}" up --build "$@"; exit 0 ;;
esac

dc up -d --wait db >/dev/null
echo "PostgreSQL работает (127.0.0.1:${TIP_DB_PORT:-5433})."
# Свой SearXNG, если его поднимали командой ./run.sh searxng.
if [ -n "$SEARXNG_SECRET" ] && [ "$OSINT_SEARXNG_URL" = "http://127.0.0.1:${SEARXNG_PORT:-8888}" ]; then
  dc --profile searxng up -d searxng >/dev/null 2>&1 && echo "SearXNG работает ($OSINT_SEARXNG_URL)." || echo "SearXNG не запустился — поиск упоминаний недоступен."
fi
# Свой certstream, если его поднимали командой ./run.sh certstream.
if [ "$COLLECTOR_CERTSTREAM_URL" = "ws://127.0.0.1:${CERTSTREAM_PORT:-8091}/domains-only" ]; then
  dc --profile certstream up -d certstream >/dev/null 2>&1 && echo "certstream работает ($COLLECTOR_CERTSTREAM_URL)." || echo "certstream не запустился — новые сертификаты не отслеживаются."
fi

case "$mode" in
  backup)
    db="${2:-tip}"
    mkdir -p backups
    out="backups/$db-$(date +%Y%m%d-%H%M%S).sql.gz"
    # --clean: при восстановлении старые таблицы сначала удаляются.
    dc exec -T db pg_dump -U tip -d "$db" --clean --if-exists --no-owner | gzip > "$out"
    gzip -t "$out"
    chmod 600 "$out"
    # Храним 14 последних копий каждой базы.
    ls -1t backups/"$db"-*.sql.gz 2>/dev/null | tail -n +15 | xargs -r rm --
    echo "Копия сохранена: $out ($(du -h "$out" | cut -f1))"; exit 0 ;;
  restore)
    file="$2"; db="${3:-tip}"
    [ -f "$file" ] || { echo "Использование: ./run.sh restore <файл.sql.gz> [база]"; exit 2; }
    if [ "$TIP_YES" != "1" ]; then
      read -r -p "Содержимое базы «$db» будет заменено копией из $file. Продолжить? [да/нет] " answer
      [ "$answer" = "да" ] || { echo "Отменено."; exit 1; }
    fi
    ensure_db "$db"
    gunzip -c "$file" | psql_db "$db" >/dev/null
    echo "База «$db» восстановлена из $file: инцидентов $(psql_db "$db" -tAc "SELECT COUNT(*) FROM incidents"), пользователей $(psql_db "$db" -tAc "SELECT COUNT(*) FROM users")."
    exit 0 ;;
  demo-reset)
    psql_db tip -c "DROP DATABASE IF EXISTS tip_demo"
    echo "Демо-база удалена. Создать заново: ./run.sh demo"; exit 0 ;;
  test)
    shift
    psql_db tip -c "DROP DATABASE IF EXISTS tip_test" -c "CREATE DATABASE tip_test"
    TIP_TEST_DATABASE_URL="$(db_url tip_test)" cargo test "$@"
    (cd services/analyzer && python3 -B -m unittest -q test_analysis)
    osint_env && (cd services/osint && .venv/bin/python -B -m unittest -q test_service test_osint_modules)
    (cd services/collector && python3 -B -m unittest -q test_collector)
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
  maigret_env || echo "Maigret не установлен — проверка ников недоступна."
  # urx (hahwul/urx, MIT) — история сайтов в веб-архивах. Ставится один раз, сборка ~3 минуты.
  if ! command -v urx >/dev/null && [ ! -x "$HOME/.cargo/bin/urx" ]; then
    echo "Ставлю urx для истории сайтов в веб-архивах (один раз)…"
    cargo install urx --locked --version 0.11.0 >/dev/null 2>&1 || echo "urx не установлен — история сайтов недоступна."
  fi
  if osint_env; then
    # Поиск упоминаний работает, только если в .env указан поисковик: OSINT_SEARXNG_URL или OSINT_BRAVE_API_KEY.
    "$OSINT_PY" -B services/osint/service.py & pids+=($!)
  else
    echo "OSINT Service не запущен: не удалось подготовить окружение (нужен uv или python3-venv)."
  fi
  if py_env collector; then
    "$COLLECTOR_PY" -B services/collector/service.py & pids+=($!)
  else
    echo "Collector Service не запущен: не удалось подготовить окружение (нужен uv или python3-venv)."
  fi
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
