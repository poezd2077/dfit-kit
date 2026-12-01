use super::*;

// ---------- вызовы микросервисов ----------

/// Адрес сервиса из реестра, если он не помечен как упавший.
pub(crate) async fn service_url(st: &AppState, name: &str) -> Option<String> {
    sqlx::query_scalar("SELECT url FROM services WHERE name = $1 AND status <> 'down'")
        .bind(name)
        .fetch_optional(&st.db)
        .await
        .ok()
        .flatten()
}

/// POST к сервису по внутреннему API. None — сервиса нет или он не ответил:
/// ядро тогда справляется само.
pub(crate) async fn call_service(st: &AppState, name: &str, path: &str, body: &Value) -> Option<Value> {
    call_service_within(st, name, path, body, Duration::from_secs(2)).await
}

/// То же, но со своим пределом ожидания: разбор большого графа идёт дольше двух секунд.
pub(crate) async fn call_service_within(st: &AppState, name: &str, path: &str, body: &Value, limit: Duration) -> Option<Value> {
    let base = service_url(st, name).await?;
    let sent = st
        .http
        .post(format!("{base}/api/v1{path}"))
        .header("x-service-token", st.service_token.as_str())
        .timeout(limit)
        .json(body)
        .send()
        .await;
    let res = match sent {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            eprintln!("[{name}] ответ {}", r.status());
            return None;
        }
        Err(e) => {
            eprintln!("[{name}] недоступен: {e}");
            return None;
        }
    };
    let v: Value = res.json().await.ok()?;
    (v["success"] == true).then_some(v)
}

/// Отпечатки индикаторов: через Hash Service, а если его нет — тем же
/// алгоритмом внутри ядра, чтобы приём инцидентов не останавливался.
pub(crate) async fn hash_indicators(st: &AppState, items: &[(String, String)]) -> Vec<String> {
    if !items.is_empty() {
        let body = json!({
            "items": items.iter().map(|(k, v)| json!({ "type": k, "value": v })).collect::<Vec<_>>()
        });
        if let Some(v) = call_service(st, "hash-service", "/hash", &body).await {
            let hashes: Vec<String> = v["hashes"]
                .as_array()
                .map(|a| a.iter().filter_map(|h| h.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if hashes.len() == items.len() && hashes.iter().all(|h| h.len() == 64) {
                return hashes;
            }
            eprintln!("[hash-service] неожиданный ответ, считаю сам");
        }
    }
    items.iter().map(|(k, v)| sha256_hex(&format!("{k}:{v}"))).collect()
}

// ---------- реестр сервисов и журнал ----------

#[derive(Deserialize)]
pub(crate) struct ServiceIn {
    pub(crate) name: String,
    pub(crate) url: String,
    #[serde(default = "default_version")]
    pub(crate) api_version: String,
}
pub(crate) fn default_version() -> String {
    "v1".into()
}

pub(crate) async fn list_services(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let rows: Vec<(i64, String, String, String, String, String)> = sqlx::query_as(&format!(
        "SELECT id, name, url, api_version, status, {registered} FROM services ORDER BY name",
        registered = ts("registered_at")
    ))
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, url, api_version, status, registered_at)| {
            json!({ "id": id, "name": name, "url": url, "api_version": api_version, "status": status, "registered_at": registered_at })
        })
        .collect();
    ok(json!({ "success": true, "services": rows }))
}

pub(crate) async fn register_service(
    State(st): State<AppState>,
    user: AuthUser,
    ApiJson(s): ApiJson<ServiceIn>,
) -> ApiResult {
    user.require_admin()?;
    let name = s.name.trim();
    let url = s.url.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad("Имя сервиса: от 1 до 64 символов"));
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(ApiError::bad("Адрес сервиса должен начинаться с http:// или https://"));
    }
    let mut db = st.db.acquire().await?;
    sqlx::query(
        "INSERT INTO services (name, url, api_version) VALUES ($1, $2, $3)
         ON CONFLICT (name) DO UPDATE SET url = excluded.url, api_version = excluded.api_version",
    )
    .bind(name)
    .bind(url)
    .bind(s.api_version.trim())
    .execute(&mut *db)
    .await?;
    audit(&mut db, Some(user.id), "service.register", name).await;
    created(json!({ "success": true }))
}

/// Запрос пришёл от сервиса платформы: проверка общего токена без утечки по времени.
pub(crate) fn require_service(st: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let sent = headers.get("x-service-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    let expected = st.service_token.as_str();
    let same = !expected.is_empty()
        && sent.len() == expected.len()
        && sent.bytes().zip(expected.bytes()).fold(0, |acc, (a, b)| acc | (a ^ b)) == 0;
    if same { Ok(()) } else { Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Нужен токен сервиса")) }
}

/// Внутреннее API: сервис сам сообщает ядру свой адрес. Доступ по общему токену.
pub(crate) async fn internal_register(
    State(st): State<AppState>,
    headers: HeaderMap,
    ApiJson(s): ApiJson<ServiceIn>,
) -> ApiResult {
    require_service(&st, &headers)?;
    let name = s.name.trim();
    let url = s.url.trim().trim_end_matches('/');
    if name.is_empty() || name.chars().count() > 64 || !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(ApiError::bad("Нужны имя сервиса и адрес http(s)://"));
    }
    let mut db = st.db.acquire().await?;
    let known: Option<String> = sqlx::query_scalar("SELECT status FROM services WHERE name = $1")
        .bind(name)
        .fetch_optional(&mut *db)
        .await?;
    sqlx::query(
        "INSERT INTO services (name, url, api_version, status) VALUES ($1, $2, $3, 'up')
         ON CONFLICT (name) DO UPDATE SET url = excluded.url, api_version = excluded.api_version, status = 'up'",
    )
    .bind(name)
    .bind(url)
    .bind(s.api_version.trim())
    .execute(&mut *db)
    .await?;
    if known.as_deref() != Some("up") {
        audit(&mut db, None, "service.up", &format!("{name} {url}")).await;
    }
    ok(json!({ "success": true }))
}

/// Раз в 10 секунд опрашивает /health каждого сервиса и обновляет состояние в реестре.
pub async fn health_loop(st: AppState) {
    loop {
        let list: Vec<(i64, String, String, String)> =
            sqlx::query_as("SELECT id, name, url, status FROM services")
                .fetch_all(&st.db)
                .await
                .unwrap_or_default();
        for (id, name, url, old) in list {
            let up = matches!(
                st.http.get(format!("{url}/api/v1/health")).send().await,
                Ok(r) if r.status().is_success()
            );
            let new = if up { "up" } else { "down" };
            if new != old {
                if let Ok(mut db) = st.db.acquire().await {
                    let _ = sqlx::query("UPDATE services SET status = $1 WHERE id = $2")
                        .bind(new)
                        .bind(id)
                        .execute(&mut *db)
                        .await;
                    audit(&mut db, None, if up { "service.up" } else { "service.down" }, &name).await;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

pub(crate) async fn list_audit(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(&format!(
        "SELECT a.id, {created}, COALESCE(u.username, '—'), a.action, a.details
         FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
         ORDER BY a.id DESC LIMIT 100",
        created = ts("a.created_at")
    ))
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, created_at, user, action, details)| {
            json!({ "id": id, "created_at": created_at, "user": user, "action": action, "details": details })
        })
        .collect();
    ok(json!({ "success": true, "entries": rows }))
}

/// Проверка журнала: каждая запись должна сходиться с отпечатком предыдущей.
pub(crate) async fn verify_audit(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let (total, broken, first): (i64, i64, Option<i64>) = sqlx::query_as(
        "WITH chain AS (
             SELECT seq, hash,
                    audit_hash(lag(hash) OVER (ORDER BY seq), seq, user_id, action, details, created_at) AS expected,
                    seq - lag(seq, 1, 0::bigint) OVER (ORDER BY seq) AS gap
             FROM audit_log)
         SELECT COUNT(*), COUNT(*) FILTER (WHERE hash IS DISTINCT FROM expected OR gap <> 1),
                MIN(seq) FILTER (WHERE hash IS DISTINCT FROM expected OR gap <> 1)
         FROM chain",
    )
    .fetch_one(&st.db)
    .await?;
    ok(json!({ "success": true, "records": total, "intact": broken == 0, "first_broken": first }))
}

