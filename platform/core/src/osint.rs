use super::*;

// ---------- проверка номеров (OSINT Service) ----------

/// Сколько номеров за один проход получают офлайн-анализ.
pub(crate) const OSINT_OFFLINE_BATCH: i64 = 100;
/// Что отправить OSINT Service для поиска упоминаний: номер и публичные Telegram-каналы,
/// которые администратор задал для Collector Service (в них ищется номер через t.me/s/<канал>?q=).
pub(crate) async fn mentions_body(db: &PgPool, kind: &str, value: &str) -> Result<Value, ApiError> {
    let channels = collector_config(db).await?.channels;
    Ok(json!({ "type": kind, "value": value, "tg_channels": channels }))
}

/// Какие типы индикаторов проверяет OSINT Service и есть ли у типа разбор без поиска по сайтам.
pub(crate) const OSINT_TYPES: [&str; 4] = ["phone", "email", "name", "domain"];

/// Что проверять для индикатора: ссылка проверяется по её сайту (история сайта в веб-архивах).
pub(crate) fn osint_target(kind: &str, value: &str) -> Option<(String, String)> {
    if kind == "url" {
        return host_of(kind, value).map(|h| ("domain".to_string(), h));
    }
    OSINT_TYPES.contains(&kind).then(|| (kind.to_string(), value.to_string()))
}
pub(crate) const OSINT_ANALYZE_TYPES: [&str; 2] = ["phone", "email"];
pub(crate) fn job_key(kind: &str, value: &str) -> String {
    format!("{kind}:{value}")
}

/// Поиск упоминаний идёт минутами, поэтому по кнопке он запускается в фоне.
/// Здесь — номера, для которых поиск идёт сейчас (None) или последний поиск не удался (Some(причина)).
pub(crate) fn mention_jobs() -> &'static std::sync::Mutex<HashMap<String, Option<String>>> {
    static JOBS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Option<String>>>> = std::sync::OnceLock::new();
    JOBS.get_or_init(Default::default)
}
/// Сколько ждать поиска упоминаний одного номера.
pub(crate) const OSINT_MENTIONS_TIMEOUT: Duration = Duration::from_secs(900);

// ---------- ники: на каких сайтах есть профиль (OSINT Service + Maigret) ----------

/// Проверка ника — сотни запросов к сайтам и несколько минут, поэтому только по кнопке и в фоне.
pub(crate) const USERNAME_TIMEOUT: Duration = Duration::from_secs(1200);

pub(crate) async fn load_username_osint(db: &PgPool, username: &str) -> Result<Value, ApiError> {
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(&format!(
        "SELECT o.result, {at}, u.username FROM username_osint o LEFT JOIN users u ON u.id = o.checked_by WHERE o.username = $1",
        at = ts("o.checked_at")
    ))
    .bind(username)
    .fetch_optional(db)
    .await?;
    let mut job = mention_jobs().lock().unwrap().get(&format!("username:{username}")).cloned();
    let queued:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE kind='osint_username' AND payload->'input'->>'value'=$1 AND state IN ('queued','running','cancel_requested'))").bind(username).fetch_one(db).await?;
    if queued {job=Some(None);}
    let mut out = json!({ "pending": matches!(job, Some(None)), "error": job.flatten(), "result": null, "checked_at": null, "checked_by": null });
    if let Some((result, at, by)) = row {
        out["result"] = serde_json::from_str(&result).unwrap_or(Value::Null);
        out["checked_at"] = json!(at);
        out["checked_by"] = json!(by);
    }
    Ok(out)
}

/// Проверить ник из базы: на каких сайтах есть профиль с таким именем. Идёт в фоне.
pub(crate) async fn username_check_now(State(st): State<AppState>, user: AuthUser, headers:HeaderMap, ApiJson(o): ApiJson<OsintIn>) -> ApiResult {
    user.require_permission("osint.run")?;
    let nick = normalize("username", &o.value).map_err(ApiError::bad)?;
    let known: bool = sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM indicators x WHERE type='username' AND value=$1 AND {})",user.indicator_filter("x")))
        .bind(&nick)
        .fetch_one(&st.db)
        .await?;
    // Вариант ника, которого нет в базе, проверяется, только если он построен из ФИО или ника из базы.
    let derived = match (&known, &o.from_type, &o.from_value) {
        (false, Some(ft), Some(fv)) => candidates_for(&st, ft, fv,&user).await?.iter().any(|c| c["username"] == nick.as_str()),
        _ => false,
    };
    if !known && !derived {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "Этого ника нет в базе: проверяются ники из инцидентов и варианты, построенные из них"));
    }
    if service_url(&st, "osint-service").await.is_none() {
        return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "OSINT Service недоступен"));
    }
    if current_job_id().is_none(){
        let (kind,value)=if known{("username".to_string(),nick.clone())}else{let k=o.from_type.clone().unwrap();let v=normalize(&k,o.from_value.as_deref().unwrap()).map_err(ApiError::bad)?;(k,v)};
        return enqueue_osint(&st,&user,"osint_username",&kind,&value,&o,&headers).await;
    }
    let key = format!("username:{nick}");
    {
        let mut jobs = mention_jobs().lock().unwrap();
        if matches!(jobs.get(&key), Some(None)) {
            return Err(ApiError::new(StatusCode::CONFLICT, "busy", "Проверка этого ника уже идёт"));
        }
        jobs.insert(key.clone(), None);
    }
    let mut db = st.db.acquire().await?;
    let note = match (derived, &o.from_type, &o.from_value) {
        (true, Some(ft), Some(fv)) => format!("{nick} (вариант из {ft} {fv})"),
        _ => nick.clone(),
    };
    audit(&mut db, Some(user.id), "osint.username", &note).await;
    drop(db);
    let (bg, who, n) = (st.clone(), user.id, nick.clone());
    let _running=RunningMention(key.clone());
    let failure_result:Result<Option<String>,ApiError>=async {
        let failure = match job_service_call(&bg, "osint-service", "/username/check", &json!({ "username": n }), USERNAME_TIMEOUT).await {
            Err(e) => Some(e.message),
            Ok(v) if v["errors"].as_array().is_some_and(|e| !e.is_empty()) => {
                Some(v["errors"].as_array().unwrap().iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join("; "))
            }
            Ok(v) => {
                // Кроме профилей Maigret — находки своих модулей OSINT Service (локальные файлы, соцсети).
                let result = json!({ "profiles": v["profiles"], "sites_checked": v["sites_checked"], "limitations": v["limitations"],
                                     "findings": v.get("findings").cloned().unwrap_or(json!([])),
                                     "extra_errors": v.get("extra_errors").cloned().unwrap_or(json!([])) });
                let _guard=job_guard(&bg).await?;
                sqlx::query(
                    "INSERT INTO username_osint (username, result, checked_at, checked_by) VALUES ($1, $2, now(), $3)
                     ON CONFLICT (username) DO UPDATE SET result = excluded.result, checked_at = now(), checked_by = $3",
                )
                .bind(&n)
                .bind(result.to_string())
                .bind(who)
                .execute(&bg.db)
                .await
                .err()
                .map(|_| "Не удалось сохранить результат проверки".to_string())
            }
        };
        let mut jobs = mention_jobs().lock().unwrap();
        match &failure {
            Some(why) => { jobs.insert(key.clone(), Some(why.clone())); }
            None => { jobs.remove(&key); }
        }
        Ok(failure)
    }.await;
    if let Some(why)=failure_result?{return Err(ApiError::new(StatusCode::BAD_GATEWAY,"osint_failed",why));}
    ok(json!({ "success": true, "started": true, "username": load_username_osint(&st.db, &nick).await? }))
}

/// Упоминания ищем только у номеров, которые офлайн-разбор признал существующими.
pub(crate) const VALID_PHONE: &str = r#"p.offline::jsonb -> 'findings' @> '[{"attribute": "phone.valid", "value": true}]'"#;
/// Повторно искать упоминания номера не чаще, чем раз в столько дней.
pub(crate) const OSINT_RECHECK_DAYS: i64 = 30;

pub(crate) async fn setting(db: &PgPool, key: &str) -> Result<Option<String>, ApiError> {
    Ok(sqlx::query_scalar("SELECT value FROM settings WHERE key = $1").bind(key).fetch_optional(db).await?)
}

pub(crate) async fn set_setting(c: &mut PgConnection, key: &str, value: &str) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO settings (key, value) VALUES ($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = now()",
    )
    .bind(key)
    .bind(value)
    .execute(&mut *c)
    .await?;
    Ok(())
}

pub(crate) struct OsintSettings {
    /// Искать упоминания автоматически. По умолчанию выключено: это внешние запросы.
    pub(crate) mentions_enabled: bool,
    pub(crate) daily_limit: i64,
    /// Автоматически проверяются только номера, которые встречаются хотя бы в стольких инцидентах.
    pub(crate) min_incidents: i64,
}

pub(crate) async fn osint_settings(db: &PgPool) -> Result<OsintSettings, ApiError> {
    let num = |v: Option<String>, d: i64| v.and_then(|x| x.parse().ok()).unwrap_or(d);
    Ok(OsintSettings {
        mentions_enabled: setting(db, "osint.mentions_enabled").await?.as_deref() == Some("true"),
        daily_limit: num(setting(db, "osint.daily_limit").await?, 20),
        min_incidents: num(setting(db, "osint.min_incidents").await?, 2),
    })
}

pub(crate) async fn store_offline(db: &PgPool, kind: &str, value: &str, result: &Value, by: Option<i64>) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO indicator_osint (type, value, offline, offline_at, offline_by) VALUES ($3, $1, $2, now(), $4)
         ON CONFLICT (type, value) DO UPDATE SET offline = excluded.offline, offline_at = now(), offline_by = $4",
    )
    .bind(value)
    .bind(result.to_string())
    .bind(kind)
    .bind(by)
    .execute(db)
    .await?;
    Ok(())
}

pub(crate) async fn store_mentions(db: &PgPool, kind: &str, value: &str, result: &Value, by: Option<i64>) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO indicator_osint (type, value, mentions, mentions_at, mentions_by) VALUES ($4, $1, $2, now(), $3)
         ON CONFLICT (type, value) DO UPDATE SET mentions = excluded.mentions, mentions_at = now(), mentions_by = $3",
    )
    .bind(value)
    .bind(result.to_string())
    .bind(by)
    .bind(kind)
    .execute(db)
    .await?;
    Ok(())
}

pub(crate) async fn service_alive(st: &AppState) -> bool {
    let Some(url) = service_url(st, "osint-service").await else { return false };
    matches!(st.http.get(format!("{url}/api/v1/health")).timeout(Duration::from_secs(3)).send().await, Ok(r) if r.status().is_success())
}

/// Почему поиск упоминаний не выполнялся (пустая строка — выполнялся).
pub(crate) fn mentions_skipped(v: &Value) -> Option<String> {
    if v["ran"].as_array().is_some_and(|r| !r.is_empty()) {
        return None;
    }
    let why: Vec<&str> = v["skipped"].as_array().into_iter().flatten().filter_map(|s| s["reason"].as_str()).collect();
    Some(if why.is_empty() { "поиск упоминаний не выполнялся".into() } else { why.join("; ") })
}

/// Ответ сервиса без служебных полей — то, что сохраняем.
pub(crate) fn osint_result(v: &Value) -> Value {
    json!({
        "findings": v["findings"], "limitations": v["limitations"], "errors": v["errors"],
        "ran": v["ran"], "skipped": v["skipped"], "hidden_ephemeral": v["hidden_ephemeral"],
    })
}

/// Один проход фоновой проверки. Берёт номера только из таблицы индикаторов — то есть
/// только те, что уже есть в базе платформы. Возвращает (офлайн-проверок, поисков упоминаний).
pub async fn osint_tick(st: &AppState) -> Result<(usize, usize), ApiError> {
    if service_url(st, "osint-service").await.is_none() {
        return Ok((0, 0));
    }
    // 1. Разбор без поиска по сайтам — для всех номеров и почты из базы
    //    (номер — офлайн; почта — синтаксис, одноразовые ящики и MX домена).
    let fresh: Vec<(String, String)> = sqlx::query_as(
        "SELECT x.type, x.value FROM indicators x
         LEFT JOIN indicator_osint p ON p.type = x.type AND p.value = x.value
         WHERE x.type = ANY($2) AND p.offline_at IS NULL
         GROUP BY x.type, x.value ORDER BY COUNT(DISTINCT x.incident_id) DESC, x.type DESC, x.value LIMIT $1",
    )
    .bind(OSINT_OFFLINE_BATCH)
    .bind(&OSINT_ANALYZE_TYPES[..])
    .fetch_all(&st.db)
    .await?;
    let mut offline = 0;
    for (kind, phone) in fresh {
        let body = json!({ "type": kind, "value": phone });
        let v = match call_service_within(st, "osint-service", "/indicator/analyze", &body, Duration::from_secs(20)).await {
            Some(v) => osint_result(&v),
            // Сервис жив, но номер не разобрал (например, неверный номер) — запоминаем, чтобы он не держал очередь.
            None if service_alive(st).await => json!({ "findings": [], "limitations": [], "errors": ["OSINT Service не смог разобрать значение"],
                                                       "ran": [], "skipped": [], "hidden_ephemeral": 0 }),
            None => break, // сервис не отвечает — попробуем в следующий раз
        };
        store_offline(&st.db, &kind, &phone, &v, None).await?;
        offline += 1;
    }

    // 2. Поиск упоминаний: внешние запросы, только если администратор включил,
    //    только для номеров из нескольких инцидентов и в пределах дневного лимита.
    let cfg = osint_settings(&st.db).await?;
    if !cfg.mentions_enabled {
        return Ok((offline, 0));
    }
    let today: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM indicator_osint WHERE mentions_at > now() - interval '1 day' AND mentions_by IS NULL",
    )
    .fetch_one(&st.db)
    .await?;
    if today >= cfg.daily_limit {
        return Ok((offline, 0));
    }
    let next: Option<String> = sqlx::query_scalar(&format!(
        "SELECT x.value FROM indicators x
         LEFT JOIN indicator_osint p ON p.type = 'phone' AND p.value = x.value
         WHERE x.type = 'phone' AND {VALID_PHONE}
           AND (p.mentions_at IS NULL OR p.mentions_at < now() - make_interval(days => $2::int))
         GROUP BY x.value
         HAVING COUNT(DISTINCT x.incident_id) >= $1
         ORDER BY COUNT(DISTINCT x.incident_id) DESC, x.value LIMIT 1"
    ))
    .bind(cfg.min_incidents)
    .bind(OSINT_RECHECK_DAYS as i32)
    .fetch_optional(&st.db)
    .await?;
    let Some(phone) = next else { return Ok((offline, 0)) };
    let body = mentions_body(&st.db, "phone", &phone).await?;
    let Some(v) = call_service_within(st, "osint-service", "/indicator/mentions", &body, OSINT_MENTIONS_TIMEOUT).await
    else {
        return Ok((offline, 0));
    };
    if mentions_skipped(&v).is_some() {
        return Ok((offline, 0)); // поисковик не настроен — номер не помечаем проверенным
    }
    store_mentions(&st.db, "phone", &phone, &osint_result(&v), None).await?;
    let mut db = st.db.acquire().await?;
    let found = v["findings"].as_array().map_or(0, |f| f.iter().filter(|x| x["attribute"] == "mention.phone").count());
    audit(&mut db, None, "osint.mentions", &format!("{phone}: упоминаний {found} (автоматически)")).await;
    Ok((offline, 1))
}

/// Фоновая проверка номеров раз в 20 секунд.
pub async fn osint_loop(st: AppState) {
    loop {
        if let Err(e) = osint_tick(&st).await {
            eprintln!("[osint] {}", e.message);
        }
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
}

pub(crate) async fn load_osint(db: &PgPool, kind: &str, value: &str) -> Result<Option<Value>, ApiError> {
    let row: Option<(Option<String>, Option<String>, Option<String>, Option<String>, Option<String>)> = sqlx::query_as(&format!(
        "SELECT p.offline, {off}, p.mentions, {men}, u.username FROM indicator_osint p
         LEFT JOIN users u ON u.id = p.mentions_by WHERE p.type = $1 AND p.value = $2",
        off = ts("p.offline_at"),
        men = ts("p.mentions_at")
    ))
    .bind(kind)
    .bind(value)
    .fetch_optional(db)
    .await?;
    let mut job = mention_jobs().lock().unwrap().get(&job_key(kind, value)).cloned();
    let queued:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jobs WHERE kind='osint_mentions' AND payload->>'target_type'=$1 AND payload->>'target_value'=$2 AND state IN ('queued','running','cancel_requested'))").bind(kind).bind(value).fetch_one(db).await?;
    if queued {job=Some(None);}
    // Поиск по кнопке запущен, а строки ещё нет (у ФИО нет разбора без поиска) — всё равно показываем «идёт поиск».
    let row = row.or_else(|| job.as_ref().map(|_| (None, None, None, None, None)));
    Ok(row.map(|(offline, offline_at, mentions, mentions_at, by)| {
        let parse = |t: Option<String>| t.and_then(|x| serde_json::from_str::<Value>(&x).ok());
        json!({
            "mentions_pending": matches!(job, Some(None)),
            "mentions_error": job.flatten(),
            "offline": parse(offline), "offline_at": offline_at,
            "mentions": parse(mentions), "mentions_at": mentions_at,
            "mentions_by": if mentions_at.is_some() { json!(by.unwrap_or_else(|| "автоматически".into())) } else { Value::Null },
        })
    }))
}

#[derive(Deserialize,Serialize)]
pub(crate) struct OsintIn {
    /// Тип индикатора: phone (по умолчанию), email или name. Для ника — свой маршрут.
    #[serde(rename = "type", default)]
    pub(crate) kind: Option<String>,
    pub(crate) value: String,
    /// Для проверки варианта ника: из какого ФИО или ника он построен (они должны быть в базе).
    #[serde(default)]
    pub(crate) from_type: Option<String>,
    #[serde(default)]
    pub(crate) from_value: Option<String>,
}

/// Варианты ников из ФИО или ника (username-generation-guide в OSINT Service). Только для значений из базы.
pub(crate) async fn candidates_for(st: &AppState, kind: &str, value: &str,user:&AuthUser) -> Result<Vec<Value>, ApiError> {
    if kind != "name" && kind != "username" {
        return Err(ApiError::bad("Варианты ников строятся из ФИО или ника"));
    }
    let value = normalize(kind, value).map_err(ApiError::bad)?;
    let known: bool = sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM indicators x WHERE type=$1 AND value=$2 AND {})",user.indicator_filter("x")))
        .bind(kind)
        .bind(&value)
        .fetch_one(&st.db)
        .await?;
    if !known {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "Этого значения нет в базе: варианты строятся только из того, что есть в инцидентах"));
    }
    let v = call_service_within(st, "osint-service", "/username/candidates", &json!({ "type": kind, "value": value }), Duration::from_secs(10))
        .await
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "OSINT Service недоступен"))?;
    Ok(v["candidates"].as_array().cloned().unwrap_or_default())
}

#[derive(Deserialize)]
pub(crate) struct CandidatesIn {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) value: String,
}

/// Варианты ников с отметками: есть ли такой ник в базе и проверяли ли его через Maigret.
pub(crate) async fn username_candidates(State(st): State<AppState>, user: AuthUser, ApiJson(c): ApiJson<CandidatesIn>) -> ApiResult {
    user.require_permission("osint.run")?;
    let list = candidates_for(&st, &c.kind, &c.value,&user).await?;
    let mut out = Vec::new();
    for cand in list {
        let Some(nick) = cand["username"].as_str().map(String::from) else { continue };
        let incidents: i64 = sqlx::query_scalar(&format!("SELECT COUNT(DISTINCT incident_id) FROM indicators x WHERE type='username' AND value=$1 AND {}",user.indicator_filter("x")))
            .bind(&nick)
            .fetch_one(&st.db)
            .await?;
        let check = load_username_osint(&st.db, &nick).await?;
        out.push(json!({ "username": nick, "how": cand["how"], "incidents": incidents, "check": check }));
    }
    ok(json!({ "success": true, "candidates": out }))
}

/// Проверить номер, почту или ФИО сейчас (по кнопке следователя): разбор и поиск упоминаний.
/// Проверяется только то, что есть в базе платформы.
pub(crate) async fn osint_check_now(State(st): State<AppState>, user: AuthUser, headers:HeaderMap, ApiJson(o): ApiJson<OsintIn>) -> ApiResult {
    user.require_permission("osint.run")?;
    let asked = o.kind.clone().unwrap_or_else(|| "phone".into());
    if asked != "url" && !OSINT_TYPES.contains(&asked.as_str()) {
        return Err(ApiError::bad("Проверяются номера, почта, ФИО, сайты и ссылки; для ника — своя кнопка"));
    }
    let asked_value = normalize(&asked, &o.value).map_err(ApiError::bad)?;
    let known: bool = sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM indicators x WHERE type=$1 AND value=$2 AND {})",user.indicator_filter("x")))
        .bind(&asked)
        .bind(&asked_value)
        .fetch_one(&st.db)
        .await?;
    if !known {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "Этого значения нет в базе: проверяется только то, что есть в инцидентах"));
    }
    if current_job_id().is_none(){if service_url(&st,"osint-service").await.is_none(){return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"unavailable","OSINT Service недоступен"));}return enqueue_osint(&st,&user,"osint_mentions",&asked,&asked_value,&o,&headers).await;}
    let (kind, phone) = osint_target(&asked, &asked_value).ok_or_else(|| ApiError::bad("Нечего проверять"))?;
    let unavailable = || ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "OSINT Service недоступен");
    if OSINT_ANALYZE_TYPES.contains(&kind.as_str()) {
        let body = json!({ "type": kind, "value": phone });
        let v = job_service_call(&st, "osint-service", "/indicator/analyze", &body, Duration::from_secs(20)).await?;
        let _guard=job_guard(&st).await?;
        store_offline(&st.db, &kind, &phone, &osint_result(&v), Some(user.id)).await?;
    } else if service_url(&st, "osint-service").await.is_none() {
        return Err(unavailable());
    }
    let key = job_key(&kind, &phone);
    {
        let mut jobs = mention_jobs().lock().unwrap();
        if matches!(jobs.get(&key), Some(None)) {
            return Err(ApiError::new(StatusCode::CONFLICT, "busy", "Поиск упоминаний уже идёт"));
        }
        jobs.insert(key.clone(), None);
    }
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "osint.check", &format!("{kind} {phone}")).await;
    drop(db);
    // Поиск упоминаний — в фоне; страница индикатора покажет результат, когда он будет готов.
    let (bg, who, ph, k) = (st.clone(), user.id, phone.clone(), kind.clone());
    let body = mentions_body(&st.db, &kind, &phone).await?;
    let _running=RunningMention(key.clone());
    let failure_result:Result<Option<String>,ApiError>=async {
        let failure = match job_service_call(&bg, "osint-service", "/indicator/mentions", &body, OSINT_MENTIONS_TIMEOUT).await {
            Err(e) => Some(e.message),
            Ok(v) => match mentions_skipped(&v) {
                // Ни один источник не отработал: прежний результат не затираем.
                Some(why) => Some(if v["errors"].as_array().is_some_and(|e| !e.is_empty()) {
                    v["errors"].as_array().unwrap().iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join("; ")
                } else {
                    format!("поиск не выполнялся: {why}")
                }),
                None => {let _guard=job_guard(&bg).await?;store_mentions(&bg.db, &k, &ph, &osint_result(&v), Some(who)).await.err().map(|e| e.message)},
            },
        };
        let mut jobs = mention_jobs().lock().unwrap();
        match &failure {
            Some(why) => { jobs.insert(key.clone(), Some(why.clone())); }
            None => { jobs.remove(&key); }
        }
        Ok(failure)
    }.await;
    if let Some(why)=failure_result?{return Err(ApiError::new(StatusCode::BAD_GATEWAY,"osint_failed",why));}
    ok(json!({ "success": true, "started": true, "osint": load_osint(&st.db, &kind, &phone).await? }))
}

pub(crate) async fn get_osint_settings(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_permission("osint.configure")?;
    let cfg = osint_settings(&st.db).await?;
    let url = service_url(&st, "osint-service").await;
    let health = match &url {
        Some(u) => match st.http.get(format!("{u}/api/v1/health")).send().await {
            Ok(r) => r.json::<Value>().await.ok(),
            Err(_) => None,
        },
        None => None,
    };
    let db = st.db.clone();
    let count = |sql: &'static str| {
        let db = db.clone();
        async move { sqlx::query_scalar::<_, i64>(sql).fetch_one(&db).await }
    };
    let phones = count("SELECT COUNT(DISTINCT value) FROM indicators WHERE type = 'phone'").await?;
    let offline = count("SELECT COUNT(*) FROM indicator_osint WHERE type = 'phone' AND offline_at IS NOT NULL").await?;
    let mentions = count("SELECT COUNT(*) FROM indicator_osint WHERE type = 'phone' AND mentions_at IS NOT NULL").await?;
    let today = count("SELECT COUNT(*) FROM indicator_osint WHERE mentions_at > now() - interval '1 day' AND mentions_by IS NULL").await?;
    let candidates: i64 = sqlx::query_scalar(
        &format!("SELECT COUNT(*) FROM (SELECT x.value FROM indicators x JOIN indicator_osint p ON p.type = 'phone' AND p.value = x.value
         WHERE x.type = 'phone' AND {VALID_PHONE}
         GROUP BY x.value HAVING COUNT(DISTINCT x.incident_id) >= $1) AS t"),
    )
    .bind(cfg.min_incidents)
    .fetch_one(&st.db)
    .await?;
    ok(json!({
        "success": true,
        "mentions_enabled": cfg.mentions_enabled, "daily_limit": cfg.daily_limit, "min_incidents": cfg.min_incidents,
        "service_up": health.is_some(),
        "mentions_available": health.as_ref().is_some_and(|h| h["mentions_available"] == true),
        "mentions_reason": health.as_ref().map(|h| h["mentions_reason"].clone()),
        "phones": phones, "offline_checked": offline, "mentions_checked": mentions,
        "mentions_today": today, "candidates": candidates,
    }))
}

#[derive(Deserialize)]
pub(crate) struct OsintSettingsIn {
    pub(crate) mentions_enabled: Option<bool>,
    pub(crate) daily_limit: Option<i64>,
    pub(crate) min_incidents: Option<i64>,
}

pub(crate) async fn set_osint_settings(State(st): State<AppState>, user: AuthUser, ApiJson(p): ApiJson<OsintSettingsIn>) -> ApiResult {
    user.require_permission("osint.configure")?;
    if p.daily_limit.is_some_and(|n| !(1..=500).contains(&n)) {
        return Err(ApiError::bad("Лимит в сутки: от 1 до 500"));
    }
    if p.min_incidents.is_some_and(|n| !(1..=50).contains(&n)) {
        return Err(ApiError::bad("Порог: от 1 до 50 инцидентов"));
    }
    let mut tx = st.db.begin().await?;
    let mut changed = Vec::new();
    if let Some(on) = p.mentions_enabled {
        set_setting(&mut tx, "osint.mentions_enabled", if on { "true" } else { "false" }).await?;
        changed.push(format!("автопоиск упоминаний {}", if on { "включён" } else { "выключен" }));
    }
    if let Some(n) = p.daily_limit {
        set_setting(&mut tx, "osint.daily_limit", &n.to_string()).await?;
        changed.push(format!("лимит {n} в сутки"));
    }
    if let Some(n) = p.min_incidents {
        set_setting(&mut tx, "osint.min_incidents", &n.to_string()).await?;
        changed.push(format!("порог {n} инцидентов"));
    }
    if !changed.is_empty() {
        audit(&mut tx, Some(user.id), "osint.settings", &changed.join(", ")).await;
    }
    tx.commit().await?;
    ok(json!({ "success": true }))
}


struct RunningMention(String);
impl Drop for RunningMention{fn drop(&mut self){let mut jobs=mention_jobs().lock().unwrap();if matches!(jobs.get(&self.0),Some(None)){jobs.remove(&self.0);}}}
async fn enqueue_osint(st:&AppState,user:&AuthUser,kind:&str,source_type:&str,source_value:&str,input:&OsintIn,headers:&HeaderMap)->ApiResult{
    let incident:Option<i64>=sqlx::query_scalar(&format!("SELECT incident_id FROM indicators x WHERE type=$1 AND value=$2 AND {} ORDER BY incident_id LIMIT 1",user.indicator_filter("x"))).bind(source_type).bind(source_value).fetch_optional(&st.db).await?;
    let id=incident.ok_or_else(||ApiError::not_found("Индикатор"))?;
    let demo:bool=sqlx::query_scalar("SELECT COALESCE(u.email,'') LIKE '%@tip-demo.test' OR COALESCE(array_to_string(i.tags,','),'') ~* '(^|,)(load[^,]*|нагруз[^,]*|synthetic[^,]*|demo)(,|$)' OR i.title ~* '^(нагруз|load.?test|synthetic|демо)' FROM incidents i JOIN users u ON u.id=i.created_by WHERE i.id=$1").bind(id).fetch_one(&st.db).await?;
    if demo{return Err(ApiError::bad("Демо- и нагрузочные индикаторы во внешние источники не отправляются"));}
    let (target_type,target_value)=if kind=="osint_mentions"{osint_target(source_type,source_value).ok_or_else(||ApiError::bad("Нечего проверять"))?}else{("username".into(),normalize("username",&input.value).map_err(ApiError::bad)?)};
    let mut input=serde_json::to_value(input).map_err(|_|ApiError::bad("Неверное задание"))?;
    if kind=="osint_username"{input["value"]=json!(target_value);}
    enqueue_job(st,user,kind,Some(id),json!({"input":input,"source_type":source_type,"source_value":source_value,"target_type":target_type,"target_value":target_value}),0,0,headers).await
}
pub(crate) async fn osint_check(st:State<AppState>,user:AuthUser,headers:HeaderMap,input:ApiJson<OsintIn>)->ApiResult{osint_check_now(st,user,headers,input).await}
pub(crate) async fn username_check(st:State<AppState>,user:AuthUser,headers:HeaderMap,input:ApiJson<OsintIn>)->ApiResult{username_check_now(st,user,headers,input).await}


pub(crate) async fn osint_diagnostics(State(st):State<AppState>,user:AuthUser)->ApiResult{
 user.require_permission("osint.configure")?;
 let result=call_service_within(&st,"osint-service","/diagnostics",&json!({}),Duration::from_secs(12)).await.ok_or_else(||ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"osint_diagnostics_unavailable","OSINT Service не ответил на диагностику"))?;
 ok(result)
}
