#!/usr/bin/env bash
# Запуск платформы. Открыть: http://127.0.0.1:8080
#   ./run.sh               — рабочая база (PostgreSQL, база tip)
#   ./run.sh demo [N]      — отдельная база tip_demo с тестовыми данными (N инцидентов, по умолчанию 1200)
#   ./run.sh demo-reset    — удалить демо-базу, чтобы сгенерировать её заново
#   ./run.sh core          — только ядро, без сервисов
#   ./run.sh ai | ai-native — официальный Ollama в Docker или локально (Linux x86_64)
#   ./run.sh check         — состояние ядра, сервисов, копий и диска (для cron)
#   ./run.sh e2e           — браузерные проверки входа на отдельной базе tip_e2e
#   ./run.sh test [...]    — все тесты (на отдельной базе tip_test)
#   ./run.sh docker        — вся платформа в контейнерах (docker compose)
#   ./run.sh import-sqlite [файл] — перенести данные из старой базы SQLite (по умолчанию data/tip.db)
#   ./run.sh set-password <логин> — новый пароль учётной записи (спросит пароль)
#   ./run.sh create-admin <логин> <почта> — создать администратора (только так; спросит пароль)
#   ./run.sh set-repo <адрес> [ветка] — откуда брать обновления (репозиторий на GitHub)
#   ./run.sh update [-y]   — обновиться из репозитория: копия базы, новая версия, перезапуск
#   ./run.sh version       — какая версия сейчас и есть ли новее
#   ./run.sh backup [база] — резервная копия базы (по умолчанию tip) в папку backups/
#   ./run.sh restore <файл> [база] — восстановить базу из копии (заменяет её содержимое; для .age нужен TIP_BACKUP_KEY)
#   ./run.sh backup-key    — один раз: ключи шифрования копий (age); на сервере остаётся только открытый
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
OCR_PY=services/ocr/.venv/bin/python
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
# Боевой режим (./run.sh prod): контейнеры с Caddy. Команды для него — с обоими файлами compose.
dcp() { dc -f docker-compose.yml -f docker-compose.prod.yml --profile app "$@"; }
prod_running() { [ -n "$TIP_DOMAIN" ] && [ -n "$(dcp ps -q --status running core 2>/dev/null)" ]; }

# Команда в контейнере базы — в боевом режиме и локально.
db_exec() { if prod_running; then dcp exec -T db "$@"; else dc exec -T db "$@"; fi; }

# Шифрование копий: age (apt install age) или совместимый rage (cargo install rage).
age_bin() { command -v age || command -v rage || { [ -x "$HOME/.cargo/bin/rage" ] && echo "$HOME/.cargo/bin/rage"; }; }
age_keygen_bin() { command -v age-keygen || command -v rage-keygen || { [ -x "$HOME/.cargo/bin/rage-keygen" ] && echo "$HOME/.cargo/bin/rage-keygen"; }; }

# Резервная копия базы в backups/ (хранятся 14 последних). Работает и локально, и в боевом режиме.
# Задан TIP_BACKUP_RECIPIENT (./run.sh backup-key) — копия шифруется открытым ключом: без закрытого ключа,
# которого на сервере нет, её не прочитать.
backup_db() {
  local db="${1:-tip}" out enc=""
  mkdir -p backups
  out="backups/$db-$(date +%Y%m%d-%H%M%S).sql.gz"
  if [ -n "$TIP_BACKUP_RECIPIENT" ]; then
    enc="$(age_bin)" || true
    [ -n "$enc" ] || { echo "Задан TIP_BACKUP_RECIPIENT, но нет age: sudo apt install age (или cargo install rage). Копия не сделана."; return 1; }
    out="$out.age"
  fi
  # --clean: при восстановлении старые таблицы сначала удаляются.
  if [ -n "$enc" ]; then
    db_exec pg_dump -U tip -d "$db" --clean --if-exists --no-owner | gzip | "$enc" -r "$TIP_BACKUP_RECIPIENT" > "$out"
    head -c 21 "$out" | grep -q "age-encryption.org/v1" || { echo "Копия не зашифровалась — удаляю $out"; rm -f "$out"; return 1; }
  else
    db_exec pg_dump -U tip -d "$db" --clean --if-exists --no-owner | gzip > "$out"
    gzip -t "$out"
  fi
  chmod 600 "$out"
  ls -1t backups/"$db"-*.sql.gz* 2>/dev/null | tail -n +15 | xargs -r rm --
  echo "Копия сохранена: $out ($(du -h "$out" | cut -f1))"
  [ -n "$enc" ] || echo "Внимание: копия НЕ зашифрована. Для сервера: ./run.sh backup-key"
}

# Восстановление из копии (.sql.gz или зашифрованной .sql.gz.age — тогда нужен закрытый ключ TIP_BACKUP_KEY).
restore_db() {
  local file="$1" db="${2:-tip}"
  [ -f "$file" ] || { echo "Использование: ./run.sh restore <файл.sql.gz[.age]> [база]"; return 2; }
  if [ "${file%.age}" != "$file" ]; then
    [ -n "$TIP_BACKUP_KEY" ] && [ -f "$TIP_BACKUP_KEY" ] || { echo "Копия зашифрована: укажите закрытый ключ, например TIP_BACKUP_KEY=~/tip-backup-key.txt ./run.sh restore $file"; return 2; }
    [ -n "$(age_bin)" ] || { echo "Нет age: sudo apt install age"; return 1; }
  fi
  if [ "$TIP_YES" != "1" ]; then
    read -r -p "Содержимое базы «$db» будет заменено копией из $file. Продолжить? [да/нет] " answer
    [ "$answer" = "да" ] || { echo "Отменено."; return 1; }
  fi
  [ "$(db_exec psql -U tip -d tip -tAc "SELECT 1 FROM pg_database WHERE datname='$db'")" = "1" ] || db_exec psql -U tip -d tip -c "CREATE DATABASE $db" >/dev/null
  if [ "${file%.age}" != "$file" ]; then "$(age_bin)" -d -i "$TIP_BACKUP_KEY" "$file" | gunzip
  else gunzip -c "$file"
  fi | db_exec psql -v ON_ERROR_STOP=1 -q -U tip -d "$db" >/dev/null
  echo "База «$db» восстановлена из $file: инцидентов $(db_exec psql -U tip -d "$db" -tAc "SELECT COUNT(*) FROM incidents"), пользователей $(db_exec psql -U tip -d "$db" -tAc "SELECT COUNT(*) FROM users")."
}

psql_db() { dc exec -T db psql -v ON_ERROR_STOP=1 -q -U tip -d "$@"; }
db_url() { echo "postgres://tip:${TIP_DB_PASSWORD}@127.0.0.1:${TIP_DB_PORT:-5433}/$1"; }
ensure_db() {  # создать базу, если её ещё нет
  [ "$(psql_db tip -tAc "SELECT 1 FROM pg_database WHERE datname='$1'")" = "1" ] || psql_db tip -c "CREATE DATABASE $1"
}

case "$mode" in
  ai-native) python3 scripts/install_ollama_runtime.py; exit $? ;;
  ai)
    if prod_running; then dcp --profile ai up -d ollama; else dc --profile ai up -d ollama; fi
    echo "Локальный движок Ollama запущен. Модели: Настройки → ИИ."
    exit 0 ;;
  check)
    failed=0
    if ! python3 -B deploy/check_files.py; then failed=1; fi
    if [ -n "$TIP_DOMAIN" ]; then
      if ! dcp exec -T -e TIP_CHECK_DOCKER=1 core tip-core check; then failed=1; fi
    else
      if ! cargo run --quiet --offline -p tip-core -- check; then failed=1; fi
    fi
    exit "$failed" ;;
  stop) dc --profile searxng --profile certstream stop; exit 0 ;;
  create-admin|set-password)
    # В боевом режиме база закрыта снаружи — команда выполняется внутри контейнера ядра.
    if prod_running; then
      if [ "$mode" = create-admin ]; then
        [ -n "$3" ] || { echo "Использование: ./run.sh create-admin <логин> <почта>"; exit 2; }
        read -r -s -p "Пароль для $2 (не короче 10 символов): " pw; echo
        read -r -s -p "Ещё раз: " pw2; echo
        [ "$pw" = "$pw2" ] || { echo "Пароли не совпали"; exit 1; }
        printf '%s\n' "$pw" | dcp exec -T core tip-core create-admin "$2" "$3"; exit $?
      fi
      [ -n "$2" ] || { echo "Использование: ./run.sh set-password <логин или почта>"; exit 2; }
      read -r -s -p "Новый пароль для $2: " pw; echo
      printf '%s\n' "$pw" | dcp exec -T core tip-core set-password "$2"; exit $?
    fi ;;
  backup)
    # В боевом режиме — копия прямо из работающего контейнера, без перезапуска базы.
    if prod_running; then backup_db "${2:-tip}"; exit $?; fi ;;
  restore)
    if prod_running; then restore_db "$2" "$3"; exit $?; fi ;;
  backup-key)
    if [ -n "$TIP_BACKUP_RECIPIENT" ]; then echo "Ключ уже задан: TIP_BACKUP_RECIPIENT=$TIP_BACKUP_RECIPIENT"; exit 0; fi
    keygen="$(age_keygen_bin)" || true
    [ -n "$keygen" ] || { echo "Нет age-keygen: sudo apt install age (или cargo install rage)"; exit 1; }
    key="$HOME/tip-backup-key.txt"
    [ ! -e "$key" ] || { echo "Файл $key уже есть — не перезаписываю"; exit 1; }
    (umask 077; "$keygen" -o "$key" 2>/dev/null)
    pub="$(grep -o 'age1[0-9a-z]*' "$key" | head -1)"
    [ -n "$pub" ] || { echo "Не удалось создать ключ"; exit 1; }
    echo "TIP_BACKUP_RECIPIENT=$pub" >> .env
    echo "Открытый ключ записан в .env — копии будут шифроваться им."
    echo "ЗАКРЫТЫЙ ключ: $key"
    echo "  Перенесите его на свой компьютер (и ещё в одно надёжное место), затем удалите с сервера:"
    echo "  scp сервер:$key . && ssh сервер rm $key"
    echo "  Без закрытого ключа зашифрованные копии восстановить нельзя."
    exit 0 ;;
  set-repo)
    [ -n "$2" ] || { echo "Использование: ./run.sh set-repo <адрес репозитория на GitHub> [ветка]"; exit 2; }
    git rev-parse --git-dir >/dev/null 2>&1 || git init -q
    if git remote get-url origin >/dev/null 2>&1; then git remote set-url origin "$2"; else git remote add origin "$2"; fi
    branch="${3:-main}"
    if grep -q '^TIP_UPDATE_BRANCH=' .env; then sed -i "s|^TIP_UPDATE_BRANCH=.*|TIP_UPDATE_BRANCH=$branch|" .env; else echo "TIP_UPDATE_BRANCH=$branch" >> .env; fi
    echo "Обновления будут браться из $2 (ветка $branch). Проверить: ./run.sh version"; exit 0 ;;
  version|update)
    git rev-parse --git-dir >/dev/null 2>&1 || { echo "Эта папка — не git-копия: обновлять можно только копию, скачанную через git clone (или задайте источник: ./run.sh set-repo <адрес>)"; exit 1; }
    branch="${TIP_UPDATE_BRANCH:-main}"
    url="$(git remote get-url origin 2>/dev/null)" || { echo "Источник обновлений не задан: ./run.sh set-repo <адрес репозитория>"; exit 1; }
    echo "Сейчас: $(git log -1 --format='%h %ad  %s' --date=short 2>/dev/null || echo 'нет коммитов')"
    echo "Источник: $url (ветка $branch)"
    git fetch --quiet origin "$branch" || { echo "Не удалось связаться с репозиторием. Для закрытого репозитория нужен ключ доступа (deploy key)."; exit 1; }
    if git rev-parse -q --verify HEAD >/dev/null; then new="$(git rev-list --count HEAD..FETCH_HEAD)"; else new="все"; fi
    if [ "$new" = 0 ]; then echo "Уже последняя версия."; exit 0; fi
    echo "Новых изменений: $new"; git log --oneline HEAD..FETCH_HEAD 2>/dev/null | head -20 || git log --oneline -5 FETCH_HEAD
    [ "$mode" = version ] && { echo "Обновиться: ./run.sh update"; exit 0; }
    # Обновляем только если здесь ничего не правили руками и новая версия продолжает эту.
    if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
      echo "Здесь изменены файлы проекта — обновление остановлено, чтобы их не потерять:"; git status --short --untracked-files=no | head; exit 1
    fi
    if git rev-parse -q --verify HEAD >/dev/null && ! git merge-base --is-ancestor HEAD FETCH_HEAD; then
      echo "Версия в репозитории не продолжает эту (история переписана или здесь свои коммиты) — обновление остановлено."; exit 1
    fi
    if [ "$2" != "-y" ]; then read -r -p "Обновить? [да/нет] " answer; [ "$answer" = "да" ] || { echo "Отменено."; exit 1; }; fi
    old="$(git rev-parse --short HEAD 2>/dev/null || true)"
    if prod_running || [ -n "$(dc ps -q --status running db 2>/dev/null)" ]; then backup_db tip; else echo "База не запущена — копия не сделана."; fi
    if [ -n "$old" ]; then git merge --ff-only --quiet FETCH_HEAD; else git checkout -q -B "$branch" FETCH_HEAD; fi
    echo "Код обновлён до $(git log -1 --format='%h %s')."
    if prod_running; then
      echo "Пересобираю и перезапускаю контейнеры…"
      TIP_VERSION="$(git log -1 --format='%h %ad' --date=short)" dcp up --build -d
      echo "Готово: https://$TIP_DOMAIN. Таблицы базы обновятся сами при старте ядра."
    else
      echo "Перезапустите платформу: ./run.sh (или ./run.sh prod на сервере)."
    fi
    [ -n "$old" ] && echo "Если что-то пошло не так — откат кода: git reset --hard $old; база: ./run.sh restore <копия из backups/>"
    exit 0 ;;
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
    TIP_VERSION="$(git log -1 --format='%h %ad' --date=short 2>/dev/null || echo dev)" \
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
  backup) backup_db "${2:-tip}"; exit $? ;;
  restore) restore_db "$2" "$3"; exit $? ;;
  demo-reset)
    psql_db tip -c "DROP DATABASE IF EXISTS tip_demo"
    echo "Демо-база удалена. Создать заново: ./run.sh demo"; exit 0 ;;
  e2e)
    if [ "$(psql_db tip -tAc "SELECT 1 FROM pg_database WHERE datname = 'tip_e2e'")" != "1" ]; then
      psql_db tip -c "CREATE DATABASE tip_e2e"
    fi
    export TIP_E2E_DATABASE_URL="$(db_url tip_e2e)"
    (cd frontend && npm run build && npm run test:e2e); exit $? ;;
  test)
    shift
    psql_db tip -c "DROP DATABASE IF EXISTS tip_test" -c "CREATE DATABASE tip_test"
    TIP_TEST_DATABASE_URL="$(db_url tip_test)" cargo test "$@"
    (cd deploy && python3 -B -m unittest -q test_check_files)
    (cd services/analyzer && python3 -B -m unittest -q test_analysis)
    (cd services/llm && python3 -B -m unittest -q test_service test_management test_job_control test_embedding test_evaluation)
    py_env ocr && (cd services/ocr && .venv/bin/python -B -m unittest -q test_ocr test_service test_faces test_images test_audio)
    osint_env && (cd services/osint && .venv/bin/python -B -m unittest -q test_service test_osint_modules test_job_control test_public_sources)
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
  create-admin)
    [ -n "$3" ] || { echo "Использование: ./run.sh create-admin <логин> <почта>"; exit 2; }
    cargo build --release -p tip-core
    read -r -s -p "Пароль для $2 (не короче 10 символов): " pw; echo
    read -r -s -p "Ещё раз: " pw2; echo
    [ "$pw" = "$pw2" ] || { echo "Пароли не совпали"; exit 1; }
    printf '%s\n' "$pw" | TIP_DATABASE_URL="$(db_url tip)" target/release/tip-core create-admin "$2" "$3"; exit $? ;;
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
  # Демо: администратор создаётся регистрацией (генератор данных регистрирует admin@tip-demo.test).
  export TIP_DATABASE_URL="$(db_url tip_demo)" TIP_ADMIN_EMAIL=admin@tip-demo.test TIP_ADMIN_SIGNUP=1
else
  export TIP_DATABASE_URL="$(db_url tip)"
fi
# Версия (коммит) — показывается администратору на странице «Сервисы».
export TIP_VERSION="$(git log -1 --format='%h %ad' --date=short 2>/dev/null || echo dev)"
# Для запуска без контейнеров токен сервисов новый на каждый запуск.
export TIP_SERVICE_TOKEN="$(rand)"

pids=()
trap 'kill "${pids[@]}" 2>/dev/null' EXIT
if [ "$mode" != "core" ]; then
  "$BIN/tip-hash-service" & pids+=($!)
  "$BIN/tip-search-service" & pids+=($!)
  "$BIN/tip-graph-service" & pids+=($!)
  # Официальный локальный движок; существующий Ollama повторно не запускаем.
  if [ -x data/ollama-runtime/bin/ollama ] && ! curl -sf --max-time 2 http://127.0.0.1:11434/api/version >/dev/null; then
    OLLAMA_HOST=127.0.0.1:11434 OLLAMA_MODELS="$PWD/data/ollama-models" OLLAMA_NO_CLOUD=1 \
      OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_CONTEXT_LENGTH=8192 \
      data/ollama-runtime/bin/ollama serve > data/ollama-runtime.log 2>&1 & pids+=($!)
  fi
  python3 services/analyzer/service.py & pids+=($!)
  TIP_OLLAMA_URL="${TIP_OLLAMA_URL:-http://127.0.0.1:11434}" LLM_TIMEOUT_SECONDS="${LLM_TIMEOUT_SECONDS:-120}" python3 -B services/llm/service.py & pids+=($!)
  if py_env ocr; then
    "$OCR_PY" -B services/ocr/service.py & pids+=($!)
  else
    echo "OCR Service не запущен: не удалось подготовить окружение."
  fi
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
