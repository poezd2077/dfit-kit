//! Telegram: одноразовая привязка в личном чате и фоновая очередь без персональных данных.
use super::*;

#[derive(Clone)]
pub(crate) struct Telegram {
    token: String,
    api: String,
    site: String,
}

impl AppState {
    /// Адрес API можно заменить локальным сервером в тестах. Секрет берётся из окружения в main.
    pub fn with_telegram(mut self, token: String, api: String, site: String) -> Self {
        if !token.is_empty() {
            self.telegram = Some(Arc::new(Telegram { token, api: api.trim_end_matches('/').into(), site: site.trim_end_matches('/').into() }));
        }
        self
    }
}

pub(crate) async fn telegram_profile(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let linked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM telegram_links WHERE user_id = $1 AND chat_id IS NOT NULL)")
        .bind(user.id).fetch_one(&st.db).await?;
    ok(json!({ "success": true, "configured": st.telegram.is_some(), "linked": linked }))
}

pub(crate) async fn telegram_code(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    if st.telegram.is_none() { return Err(ApiError::bad("Telegram не настроен администратором")); }
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let code: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    sqlx::query("INSERT INTO telegram_links(user_id, code_hash, expires_at) VALUES ($1, $2, now() + interval '10 minutes')
        ON CONFLICT(user_id) DO UPDATE SET code_hash = $2, expires_at = excluded.expires_at")
        .bind(user.id).bind(sha256_hex(&code)).execute(&st.db).await?;
    ok(json!({ "success": true, "code": code, "expires_in": 600 }))
}

pub(crate) async fn telegram_unlink(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let mut tx = st.db.begin().await?;
    sqlx::query("DELETE FROM telegram_links WHERE user_id = $1").bind(user.id).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM telegram_outbox WHERE user_id = $1").bind(user.id).execute(&mut *tx).await?;
    tx.commit().await?;
    ok(json!({ "success": true }))
}

pub(crate) async fn telegram_settings(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    ok(json!({ "success": true, "configured": st.telegram.is_some(),
        "enabled": setting(&st.db, "telegram.enabled").await?.as_deref() == Some("true") }))
}

#[derive(Deserialize)]
pub(crate) struct TelegramSettings { enabled: bool }
pub(crate) async fn update_telegram_settings(State(st): State<AppState>, user: AuthUser, ApiJson(p): ApiJson<TelegramSettings>) -> ApiResult {
    user.require_admin()?;
    let mut db = st.db.acquire().await?;
    set_setting(&mut db, "telegram.enabled", if p.enabled { "true" } else { "false" }).await?;
    ok(json!({ "success": true }))
}

async fn api(st: &AppState, cfg: &Telegram, method: &str, body: Value) -> Option<Value> {
    // Ошибки reqwest содержат URL с токеном: их никогда не выводим в журнал.
    let r = st.http.post(format!("{}/bot{}/{method}", cfg.api, cfg.token)).json(&body).send().await.ok()?;
    if !r.status().is_success() { return None; }
    let v: Value = r.json().await.ok()?;
    (v["ok"] == true).then_some(v["result"].clone())
}

/// Один проход; выделен для тестов с локальным API, без ожидания таймера.
pub async fn telegram_tick(st: &AppState) -> Result<(), ApiError> {
    let Some(cfg) = &st.telegram else { return Ok(()) };
    let mut tx = st.db.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(78126544)").fetch_one(&mut *tx).await?;
    if !locked { return Ok(()); }
    let offset: i64 = sqlx::query_scalar("SELECT value::bigint FROM settings WHERE key = 'telegram.offset'")
        .fetch_optional(&mut *tx).await?.unwrap_or(0);
    if let Some(updates) = api(st, cfg, "getUpdates", json!({ "offset": offset, "timeout": 0, "allowed_updates": ["message"] })).await {
        let mut next = offset;
        for update in updates.as_array().into_iter().flatten() {
            let Some(id) = update["update_id"].as_i64() else { continue };
            if id < offset { continue; }
            next = next.max(id + 1);
            let m = &update["message"];
            if m["chat"]["type"] != "private" || m["from"]["id"] != m["chat"]["id"] { continue; }
            let Some(chat) = m["chat"]["id"].as_i64() else { continue };
            let raw = m["text"].as_str().unwrap_or("");
            let code = raw.strip_prefix("/start ").unwrap_or(raw).trim();
            if code.len() != 32 || !code.bytes().all(|c| c.is_ascii_hexdigit()) { continue; }
            // Одна привязка на чат; использованный и просроченный код больше не действуют.
            sqlx::query("UPDATE telegram_links SET chat_id = $1, code_hash = NULL, expires_at = NULL
                WHERE code_hash = $2 AND expires_at > now()
                AND NOT EXISTS (SELECT 1 FROM telegram_links t WHERE t.chat_id = $1 AND t.code_hash IS DISTINCT FROM $2)")
                .bind(chat).bind(sha256_hex(code)).execute(&mut *tx).await?;
        }
        set_setting(&mut tx, "telegram.offset", &next.to_string()).await?;
    }
    let enabled: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'telegram.enabled'").fetch_optional(&mut *tx).await?;
    if enabled.as_deref() == Some("true") {
        let rows: Vec<(i64, i64, String, String)> = sqlx::query_as("SELECT o.id, t.chat_id, o.message, o.path FROM telegram_outbox o
            JOIN telegram_links t ON t.user_id = o.user_id JOIN users u ON u.id = o.user_id
            WHERE t.chat_id IS NOT NULL AND o.next_at <= now() AND o.attempts < 5
            AND (NOT $1 OR u.role = 'user' OR u.totp_enabled) ORDER BY o.id LIMIT 20")
            .bind(st.require_2fa).fetch_all(&mut *tx).await?;
        for (id, chat, message, path) in rows {
            let sent = api(st, cfg, "sendMessage", json!({ "chat_id": chat,
                "text": format!("{message}\n{}/#{path}", cfg.site), "link_preview_options": { "is_disabled": true } })).await.is_some();
            if sent {
                sqlx::query("DELETE FROM telegram_outbox WHERE id = $1").bind(id).execute(&mut *tx).await?;
            } else {
                sqlx::query("UPDATE telegram_outbox SET attempts = attempts + 1, next_at = now() + interval '1 minute' WHERE id = $1")
                    .bind(id).execute(&mut *tx).await?;
            }
        }
    }
    // Очередь не хранит старые события и не копится бесконечно при выключенной отправке.
    sqlx::query("DELETE FROM telegram_outbox WHERE attempts >= 5 OR next_at < now() - interval '7 days'").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn telegram_loop(st: AppState) {
    if st.telegram.is_none() { return; }
    loop {
        if telegram_tick(&st).await.is_err() { eprintln!("[telegram] Не удалось обработать очередь"); }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
