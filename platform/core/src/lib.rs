//! Ядро Threat Intelligence Platform: веб-сервер, API /api/v1, пользователи,
//! инциденты, реестр сервисов и журнал действий. База SQLite принадлежит только ядру.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use rusqlite::{params, Connection, OptionalExtension};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::ServeDir;
use tower_http::timeout::TimeoutLayer;

const SESSION_DAYS: i64 = 7;
const MAX_BODY: usize = 64 * 1024;
/// Сколько чужих индикаторов ядро отправляет в Search Service за один запрос.
const MAX_CANDIDATES: i64 = 5000;
/// Сколько связей «инцидент — индикатор» отдаём визуализатору.
const MAX_GRAPH_ROWS: i64 = 5000;
const INDICATOR_TYPES: [&str; 5] = ["phone", "domain", "url", "email", "other"];
/// Роли: admin — всё, включая сервисы и пользователей; investigator (следователь) —
/// ведёт инциденты и рассматривает заявки; user — смотрит и подаёт заявки.
const ROLES: [&str; 3] = ["admin", "investigator", "user"];

#[derive(Clone)]
pub struct AppState {
    db: Arc<Mutex<Connection>>,
    http: reqwest::Client,
    /// Общий токен ядра и сервисов. Пустой — внутреннее API закрыто.
    service_token: Arc<String>,
    /// Почта администратора. Задана — админом становится только учётная запись
    /// с этой почтой; не задана — первый зарегистрированный пользователь.
    admin_email: Arc<Option<String>>,
}

impl AppState {
    pub fn new(conn: Connection, service_token: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("HTTP-клиент");
        Self {
            db: Arc::new(Mutex::new(conn)),
            http,
            service_token: Arc::new(service_token),
            admin_email: Arc::new(None),
        }
    }

    pub fn with_admin_email(mut self, email: Option<String>) -> Self {
        let email = email.map(|e| e.trim().to_lowercase()).filter(|e| !e.is_empty());
        self.admin_email = Arc::new(email);
        self
    }
}

// ---------- ошибки: единый формат ----------

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into() }
    }
    fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }
    fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", "Нужен вход в систему")
    }
    fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", "Недостаточно прав")
    }
    fn not_found(what: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", format!("{what}: не найдено"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "success": false,
            "error": { "code": self.code, "message": self.message }
        });
        (self.status, Json(body)).into_response()
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        eprintln!("[db] {e}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Внутренняя ошибка")
    }
}

type ApiResult = Result<Response, ApiError>;

fn ok(v: Value) -> ApiResult {
    Ok(Json(v).into_response())
}
fn created(v: Value) -> ApiResult {
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

/// JSON-тело с ошибкой в едином формате.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;
    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(v)) => Ok(ApiJson(v)),
            Err(e) => Err(ApiError::new(e.status(), "bad_request", e.body_text())),
        }
    }
}

// ---------- база ----------

pub fn init_db(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS users (
             id INTEGER PRIMARY KEY,
             username TEXT NOT NULL UNIQUE,
             password_hash TEXT NOT NULL,
             role TEXT NOT NULL,
             created_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS sessions (
             token_hash TEXT PRIMARY KEY,
             user_id INTEGER NOT NULL REFERENCES users(id),
             expires_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS incidents (
             id INTEGER PRIMARY KEY,
             title TEXT NOT NULL,
             description TEXT NOT NULL DEFAULT '',
             status TEXT NOT NULL DEFAULT 'open',
             created_by INTEGER NOT NULL REFERENCES users(id),
             created_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS indicators (
             id INTEGER PRIMARY KEY,
             incident_id INTEGER NOT NULL REFERENCES incidents(id),
             type TEXT NOT NULL,
             value TEXT NOT NULL,
             hash TEXT NOT NULL,
             UNIQUE (incident_id, type, value)
         );
         CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(type, value);
         CREATE TABLE IF NOT EXISTS services (
             id INTEGER PRIMARY KEY,
             name TEXT NOT NULL UNIQUE,
             url TEXT NOT NULL,
             api_version TEXT NOT NULL DEFAULT 'v1',
             status TEXT NOT NULL DEFAULT 'unknown',
             registered_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS audit_log (
             id INTEGER PRIMARY KEY,
             user_id INTEGER,
             action TEXT NOT NULL,
             details TEXT NOT NULL DEFAULT '',
             created_at TEXT NOT NULL DEFAULT (datetime('now'))
         );
         CREATE TABLE IF NOT EXISTS requests (
             id INTEGER PRIMARY KEY,
             title TEXT NOT NULL,
             description TEXT NOT NULL DEFAULT '',
             indicators TEXT NOT NULL DEFAULT '[]',
             status TEXT NOT NULL DEFAULT 'pending',
             created_by INTEGER NOT NULL REFERENCES users(id),
             created_at TEXT NOT NULL DEFAULT (datetime('now')),
             reviewed_by INTEGER REFERENCES users(id),
             reviewed_at TEXT,
             incident_id INTEGER,
             comment TEXT NOT NULL DEFAULT ''
         );",
    )?;
    // Обновление старых баз: новые столбцы и новое имя роли.
    add_column(conn, "users", "email", "TEXT")?;
    add_column(conn, "incidents", "request_id", "INTEGER")?;
    conn.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email IS NOT NULL;
         UPDATE users SET role = 'investigator' WHERE role = 'analyst';",
    )
}

fn add_column(conn: &Connection, table: &str, column: &str, kind: &str) -> rusqlite::Result<()> {
    let exists: bool = conn
        .prepare(&format!("SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1"))?
        .exists([column])?;
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))?;
    }
    Ok(())
}

/// Для базы, созданной до появления почты: если почта администратора ещё никому
/// не принадлежит, а админ без почты ровно один — записываем её ему.
/// Новый пароль для учётной записи (по логину или почте). Все её сессии
/// закрываются. Возвращает логин или текст ошибки.
pub fn set_password(conn: &Connection, login: &str, password: &str) -> Result<String, String> {
    if password.chars().count() < 8 {
        return Err("Пароль: не короче 8 символов".into());
    }
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT id, username FROM users WHERE username = ?1 OR email = lower(?1)",
            [login.trim()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let (id, username) = row.ok_or_else(|| format!("Учётная запись «{}» не найдена", login.trim()))?;
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();
    conn.execute("UPDATE users SET password_hash = ?1 WHERE id = ?2", params![hash, id])
        .map_err(|e| e.to_string())?;
    conn.execute("DELETE FROM sessions WHERE user_id = ?1", [id]).map_err(|e| e.to_string())?;
    audit(conn, None, "user.password_reset", &username);
    Ok(username)
}

pub fn claim_admin_email(conn: &Connection, email: &str) -> rusqlite::Result<bool> {
    let email = email.trim().to_lowercase();
    if email.is_empty() {
        return Ok(false);
    }
    let taken: bool = conn.prepare("SELECT 1 FROM users WHERE email = ?1")?.exists([&email])?;
    let admins: i64 =
        conn.query_row("SELECT COUNT(*) FROM users WHERE role = 'admin' AND email IS NULL", [], |r| r.get(0))?;
    if taken || admins != 1 {
        return Ok(false);
    }
    conn.execute("UPDATE users SET email = ?1 WHERE role = 'admin' AND email IS NULL", [&email])?;
    Ok(true)
}

fn audit(db: &Connection, user_id: Option<i64>, action: &str, details: &str) {
    if let Err(e) = db.execute(
        "INSERT INTO audit_log (user_id, action, details) VALUES (?1, ?2, ?3)",
        params![user_id, action, details],
    ) {
        eprintln!("[audit] {e}");
    }
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

// ---------- индикаторы ----------

/// Приводит индикатор к одному виду, чтобы одинаковые значения совпадали.
pub fn normalize(kind: &str, raw: &str) -> Result<String, String> {
    let v = raw.trim();
    if v.is_empty() {
        return Err("Пустое значение индикатора".into());
    }
    if v.chars().count() > 500 {
        return Err("Индикатор длиннее 500 символов".into());
    }
    match kind {
        "phone" => {
            let mut digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() == 11 && digits.starts_with('8') {
                digits.replace_range(0..1, "7");
            }
            if !(7..=15).contains(&digits.len()) {
                return Err(format!("Телефон «{v}»: нужно от 7 до 15 цифр"));
            }
            Ok(format!("+{digits}"))
        }
        "domain" => {
            let lower = v.to_lowercase();
            let no_scheme = lower.split("://").last().unwrap_or(&lower);
            let host = no_scheme.split(['/', '?', '#']).next().unwrap_or("");
            let host = host.strip_prefix("www.").unwrap_or(host);
            if !host.contains('.') || host.contains(char::is_whitespace) {
                return Err(format!("Домен «{v}» выглядит неверно"));
            }
            Ok(host.to_string())
        }
        "url" => {
            if !(v.starts_with("http://") || v.starts_with("https://")) {
                return Err(format!("Ссылка «{v}» должна начинаться с http:// или https://"));
            }
            Ok(v.to_string())
        }
        "email" => {
            let lower = v.to_lowercase();
            if !lower.contains('@') || lower.contains(char::is_whitespace) {
                return Err(format!("Почта «{v}» выглядит неверно"));
            }
            Ok(lower)
        }
        "other" => Ok(v.to_string()),
        _ => Err(format!(
            "Неизвестный тип индикатора «{kind}». Допустимые: {}",
            INDICATOR_TYPES.join(", ")
        )),
    }
}

#[derive(Deserialize, Clone)]
struct IndicatorIn {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

/// Проверяет и нормализует индикаторы до обращения к базе и сервисам.
fn prepare(inds: &[IndicatorIn]) -> Result<Vec<(String, String)>, ApiError> {
    inds.iter()
        .map(|i| normalize(&i.kind, &i.value).map(|v| (i.kind.clone(), v)).map_err(ApiError::bad))
        .collect()
}

fn insert_indicator(db: &Connection, incident_id: i64, kind: &str, value: &str, hash: &str) -> Result<(), ApiError> {
    db.execute(
        "INSERT OR IGNORE INTO indicators (incident_id, type, value, hash) VALUES (?1, ?2, ?3, ?4)",
        params![incident_id, kind, value, hash],
    )?;
    Ok(())
}

// ---------- вызовы микросервисов ----------

/// Адрес сервиса из реестра, если он не помечен как упавший.
fn service_url(st: &AppState, name: &str) -> Option<String> {
    let db = st.db.lock().unwrap();
    db.query_row(
        "SELECT url FROM services WHERE name = ?1 AND status <> 'down'",
        [name],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

/// POST к сервису по внутреннему API. None — сервиса нет или он не ответил:
/// ядро тогда справляется само.
async fn call_service(st: &AppState, name: &str, path: &str, body: &Value) -> Option<Value> {
    let base = service_url(st, name)?;
    let sent = st
        .http
        .post(format!("{base}/api/v1{path}"))
        .header("x-service-token", st.service_token.as_str())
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
async fn hash_indicators(st: &AppState, items: &[(String, String)]) -> Vec<String> {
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

// ---------- авторизация ----------

pub struct AuthUser {
    id: i64,
    username: String,
    email: Option<String>,
    role: String,
    token_hash: String,
}

impl AuthUser {
    fn require_admin(&self) -> Result<(), ApiError> {
        if self.role == "admin" { Ok(()) } else { Err(ApiError::forbidden()) }
    }
    /// Админ или следователь: может вести инциденты и рассматривать заявки.
    fn require_staff(&self) -> Result<(), ApiError> {
        if self.is_staff() { Ok(()) } else { Err(ApiError::forbidden()) }
    }
    fn is_staff(&self) -> bool {
        self.role == "admin" || self.role == "investigator"
    }
    fn json(&self) -> Value {
        json!({ "id": self.id, "username": self.username, "email": self.email, "role": self.role })
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(ApiError::unauthorized)?;
        let token_hash = sha256_hex(token);
        let db = state.db.lock().unwrap();
        let row: Option<(i64, String, String, Option<String>)> = db
            .query_row(
                "SELECT u.id, u.username, u.role, u.email FROM sessions s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.token_hash = ?1 AND s.expires_at > unixepoch()",
                [&token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let (id, username, role, email) = row.ok_or_else(ApiError::unauthorized)?;
        Ok(AuthUser { id, username, email, role, token_hash })
    }
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct RegisterIn {
    username: String,
    email: String,
    password: String,
}

async fn register(State(st): State<AppState>, ApiJson(c): ApiJson<RegisterIn>) -> ApiResult {
    let email = c.email.trim().to_lowercase();
    let email_ok = email.chars().count() <= 254
        && !email.contains(char::is_whitespace)
        && matches!(email.split_once('@'), Some((a, b)) if !a.is_empty() && b.contains('.') && !b.contains('@'));
    if !email_ok {
        return Err(ApiError::bad("Почта выглядит неверно"));
    }
    let username = c.username.trim().to_string();
    let name_ok = (3..=32).contains(&username.chars().count())
        && username.chars().all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-');
    if !name_ok {
        return Err(ApiError::bad("Логин: 3–32 символа, буквы, цифры, _ и -"));
    }
    if c.password.chars().count() < 8 {
        return Err(ApiError::bad("Пароль: не короче 8 символов"));
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(c.password.as_bytes(), &salt)
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Внутренняя ошибка"))?
        .to_string();

    let db = st.db.lock().unwrap();
    let users: i64 = db.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    let is_admin = match st.admin_email.as_deref() {
        Some(admin) => email == admin,
        None => users == 0,
    };
    let role = if is_admin { "admin" } else { "user" };
    let res = db.execute(
        "INSERT INTO users (username, email, password_hash, role) VALUES (?1, ?2, ?3, ?4)",
        params![username, email, hash, role],
    );
    match res {
        Ok(_) => {}
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            return Err(ApiError::new(StatusCode::CONFLICT, "conflict", "Логин или почта уже заняты"));
        }
        Err(e) => return Err(e.into()),
    }
    let id = db.last_insert_rowid();
    audit(&db, Some(id), "user.register", &username);
    created(json!({ "success": true, "user": { "id": id, "username": username, "email": email, "role": role } }))
}

async fn login(State(st): State<AppState>, ApiJson(c): ApiJson<Credentials>) -> ApiResult {
    let wrong = || ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Неверный логин или пароль");
    let db = st.db.lock().unwrap();
    let row: Option<(i64, String, String, String)> = db
        .query_row(
            "SELECT id, username, role, password_hash FROM users WHERE username = ?1 OR email = lower(?1)",
            [c.username.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((id, username, role, hash)) = row else {
        audit(&db, None, "login.failed", c.username.trim());
        return Err(wrong());
    };
    let parsed = PasswordHash::new(&hash).map_err(|_| wrong())?;
    if Argon2::default().verify_password(c.password.as_bytes(), &parsed).is_err() {
        audit(&db, Some(id), "login.failed", &username);
        return Err(wrong());
    }
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    db.execute("DELETE FROM sessions WHERE expires_at <= unixepoch()", [])?;
    db.execute(
        "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?1, ?2, unixepoch() + ?3)",
        params![sha256_hex(&token), id, SESSION_DAYS * 86400],
    )?;
    audit(&db, Some(id), "login.ok", &username);
    ok(json!({
        "success": true,
        "token": token,
        "user": { "id": id, "username": username, "role": role }
    }))
}

async fn logout(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let db = st.db.lock().unwrap();
    db.execute("DELETE FROM sessions WHERE token_hash = ?1", [&user.token_hash])?;
    audit(&db, Some(user.id), "logout", &user.username);
    ok(json!({ "success": true }))
}

async fn me(user: AuthUser) -> ApiResult {
    ok(json!({ "success": true, "user": user.json() }))
}

// ---------- инциденты ----------

#[derive(Deserialize)]
struct IncidentIn {
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    indicators: Vec<IndicatorIn>,
}

async fn list_incidents(State(st): State<AppState>, _user: AuthUser) -> ApiResult {
    let db = st.db.lock().unwrap();
    let mut stmt = db.prepare(
        "SELECT i.id, i.title, i.status, i.created_at, u.username,
                (SELECT COUNT(*) FROM indicators x WHERE x.incident_id = i.id),
                (SELECT COUNT(DISTINCT b.incident_id) FROM indicators a
                   JOIN indicators b ON b.type = a.type AND b.value = a.value
                                    AND b.incident_id <> a.incident_id
                  WHERE a.incident_id = i.id)
         FROM incidents i JOIN users u ON u.id = i.created_by
         ORDER BY i.id DESC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "title": r.get::<_, String>(1)?,
                "status": r.get::<_, String>(2)?,
                "created_at": r.get::<_, String>(3)?,
                "created_by": r.get::<_, String>(4)?,
                "indicator_count": r.get::<_, i64>(5)?,
                "match_count": r.get::<_, i64>(6)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    ok(json!({ "success": true, "incidents": rows }))
}

async fn create_incident(
    State(st): State<AppState>,
    user: AuthUser,
    ApiJson(inc): ApiJson<IncidentIn>,
) -> ApiResult {
    user.require_staff()?;
    let title = inc.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(ApiError::bad("Название: от 1 до 200 символов"));
    }
    if inc.indicators.len() > 100 {
        return Err(ApiError::bad("Не больше 100 индикаторов за раз"));
    }
    let items = prepare(&inc.indicators)?;
    let hashes = hash_indicators(&st, &items).await;
    let mut db = st.db.lock().unwrap();
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO incidents (title, description, created_by) VALUES (?1, ?2, ?3)",
        params![title, inc.description.trim(), user.id],
    )?;
    let id = tx.last_insert_rowid();
    for ((kind, value), hash) in items.iter().zip(&hashes) {
        insert_indicator(&tx, id, kind, value, hash)?;
    }
    audit(&tx, Some(user.id), "incident.create", &format!("#{id} {title}"));
    tx.commit()?;
    created(json!({ "success": true, "incident_id": id }))
}

fn incident_exists(db: &Connection, id: i64) -> Result<(), ApiError> {
    let found: Option<i64> = db
        .query_row("SELECT id FROM incidents WHERE id = ?1", [id], |r| r.get(0))
        .optional()?;
    found.map(|_| ()).ok_or_else(|| ApiError::not_found("Инцидент"))
}

/// Запасной поиск внутри ядра: только точные совпадения. Работает, когда
/// Search Service не подключён или не отвечает.
fn find_matches(db: &Connection, id: i64) -> Result<Vec<Value>, ApiError> {
    let mut stmt = db.prepare(
        "SELECT b.incident_id, inc.title, a.type, a.value
         FROM indicators a
         JOIN indicators b ON b.type = a.type AND b.value = a.value
                          AND b.incident_id <> a.incident_id
         JOIN incidents inc ON inc.id = b.incident_id
         WHERE a.incident_id = ?1
         ORDER BY b.incident_id",
    )?;
    let mut grouped: BTreeMap<i64, (String, Vec<Value>)> = BTreeMap::new();
    let rows = stmt.query_map([id], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
    })?;
    for row in rows {
        let (other, title, kind, value) = row?;
        grouped
            .entry(other)
            .or_insert_with(|| (title, Vec::new()))
            .1
            .push(json!({ "type": kind, "value": value, "matched": value, "reason": "exact" }));
    }
    Ok(grouped
        .into_iter()
        .map(|(other, (title, shared))| {
            json!({ "incident_id": other, "title": title, "confidence": 1.0, "shared": shared })
        })
        .collect())
}

async fn get_incident(State(st): State<AppState>, _user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    // Читаем всё нужное и отпускаем базу до обращения к сервису.
    let (incident, indicators, candidates, titles) = {
        let db = st.db.lock().unwrap();
        let incident = db
            .query_row(
                "SELECT i.id, i.title, i.description, i.status, i.created_at, u.username, i.request_id
                 FROM incidents i JOIN users u ON u.id = i.created_by WHERE i.id = ?1",
                [id],
                |r| {
                    Ok(json!({
                        "id": r.get::<_, i64>(0)?,
                        "title": r.get::<_, String>(1)?,
                        "description": r.get::<_, String>(2)?,
                        "status": r.get::<_, String>(3)?,
                        "created_at": r.get::<_, String>(4)?,
                        "created_by": r.get::<_, String>(5)?,
                        "request_id": r.get::<_, Option<i64>>(6)?,
                    }))
                },
            )
            .optional()?
            .ok_or_else(|| ApiError::not_found("Инцидент"))?;
        let mut stmt =
            db.prepare("SELECT id, type, value, hash FROM indicators WHERE incident_id = ?1 ORDER BY id")?;
        let indicators = stmt
            .query_map([id], |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "type": r.get::<_, String>(1)?,
                    "value": r.get::<_, String>(2)?,
                    "sha256": r.get::<_, String>(3)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut stmt = db.prepare(
            "SELECT x.incident_id, x.type, x.value, inc.title
             FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
             WHERE x.incident_id <> ?1 ORDER BY x.id DESC LIMIT ?2",
        )?;
        let mut titles: HashMap<i64, String> = HashMap::new();
        let mut candidates = Vec::new();
        let rows = stmt.query_map(params![id, MAX_CANDIDATES], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
        })?;
        for row in rows {
            let (other, kind, value, title) = row?;
            titles.insert(other, title);
            candidates.push(json!({ "incident_id": other, "type": kind, "value": value }));
        }
        (incident, indicators, candidates, titles)
    };

    let mut found = None;
    if !indicators.is_empty() && !candidates.is_empty() {
        let body = json!({
            "incident_id": id,
            "indicators": indicators.iter().map(|i| json!({ "type": i["type"], "value": i["value"] })).collect::<Vec<_>>(),
            "candidates": candidates,
        });
        if let Some(v) = call_service(&st, "search-service", "/search/matches", &body).await {
            if let Some(list) = v["matches"].as_array() {
                // Названия инцидентов знает только ядро: добавляем их к ответу сервиса.
                found = Some(
                    list.iter()
                        .filter_map(|m| {
                            let other = m["incident_id"].as_i64()?;
                            let title = titles.get(&other)?;
                            Some(json!({
                                "incident_id": other,
                                "title": title,
                                "confidence": m["confidence"],
                                "shared": m["shared"],
                            }))
                        })
                        .collect::<Vec<_>>(),
                );
            }
        }
    }
    let (matches, source) = match found {
        Some(m) => (m, "search-service"),
        None => (find_matches(&st.db.lock().unwrap(), id)?, "core"),
    };
    ok(json!({
        "success": true,
        "incident": incident,
        "indicators": indicators,
        "matches": matches,
        "matches_source": source,
    }))
}

#[derive(Deserialize)]
struct IncidentPatch {
    title: Option<String>,
    description: Option<String>,
    status: Option<String>,
}

/// Правка инцидента: название, описание, статус — любое сочетание.
async fn update_incident(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(p): ApiJson<IncidentPatch>,
) -> ApiResult {
    user.require_staff()?;
    let title = p.title.as_deref().map(str::trim);
    if let Some(t) = title {
        if t.is_empty() || t.chars().count() > 200 {
            return Err(ApiError::bad("Название: от 1 до 200 символов"));
        }
    }
    if let Some(s) = p.status.as_deref() {
        if s != "open" && s != "closed" {
            return Err(ApiError::bad("Статус: open или closed"));
        }
    }
    let db = st.db.lock().unwrap();
    incident_exists(&db, id)?;
    let mut changed = Vec::new();
    if let Some(t) = title {
        db.execute("UPDATE incidents SET title = ?1 WHERE id = ?2", params![t, id])?;
        changed.push("название".to_string());
    }
    if let Some(d) = p.description.as_deref() {
        db.execute("UPDATE incidents SET description = ?1 WHERE id = ?2", params![d.trim(), id])?;
        changed.push("описание".to_string());
    }
    if let Some(s) = p.status.as_deref() {
        db.execute("UPDATE incidents SET status = ?1 WHERE id = ?2", params![s, id])?;
        changed.push(format!("статус -> {s}"));
    }
    if !changed.is_empty() {
        audit(&db, Some(user.id), "incident.update", &format!("#{id}: {}", changed.join(", ")));
    }
    ok(json!({ "success": true }))
}

async fn delete_indicator(
    State(st): State<AppState>,
    user: AuthUser,
    Path((id, indicator_id)): Path<(i64, i64)>,
) -> ApiResult {
    user.require_staff()?;
    let db = st.db.lock().unwrap();
    let n = db.execute("DELETE FROM indicators WHERE id = ?1 AND incident_id = ?2", params![indicator_id, id])?;
    if n == 0 {
        return Err(ApiError::not_found("Индикатор"));
    }
    audit(&db, Some(user.id), "indicator.delete", &format!("#{id}"));
    ok(json!({ "success": true }))
}

/// Удаление инцидента целиком — только администратор.
async fn delete_incident(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_admin()?;
    let mut db = st.db.lock().unwrap();
    incident_exists(&db, id)?;
    let tx = db.transaction()?;
    tx.execute("DELETE FROM indicators WHERE incident_id = ?1", [id])?;
    tx.execute("DELETE FROM incidents WHERE id = ?1", [id])?;
    audit(&tx, Some(user.id), "incident.delete", &format!("#{id}"));
    tx.commit()?;
    ok(json!({ "success": true }))
}

async fn add_indicator(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(ind): ApiJson<IndicatorIn>,
) -> ApiResult {
    user.require_staff()?;
    let items = prepare(std::slice::from_ref(&ind))?;
    let hashes = hash_indicators(&st, &items).await;
    let db = st.db.lock().unwrap();
    incident_exists(&db, id)?;
    insert_indicator(&db, id, &items[0].0, &items[0].1, &hashes[0])?;
    audit(&db, Some(user.id), "indicator.add", &format!("#{id} {}", ind.kind));
    created(json!({ "success": true }))
}

// ---------- реестр сервисов и журнал ----------

#[derive(Deserialize)]
struct ServiceIn {
    name: String,
    url: String,
    #[serde(default = "default_version")]
    api_version: String,
}
fn default_version() -> String {
    "v1".into()
}

async fn list_services(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let db = st.db.lock().unwrap();
    let mut stmt =
        db.prepare("SELECT id, name, url, api_version, status, registered_at FROM services ORDER BY name")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "url": r.get::<_, String>(2)?,
                "api_version": r.get::<_, String>(3)?,
                "status": r.get::<_, String>(4)?,
                "registered_at": r.get::<_, String>(5)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    ok(json!({ "success": true, "services": rows }))
}

async fn register_service(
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
    let db = st.db.lock().unwrap();
    db.execute(
        "INSERT INTO services (name, url, api_version) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET url = excluded.url, api_version = excluded.api_version",
        params![name, url, s.api_version.trim()],
    )?;
    audit(&db, Some(user.id), "service.register", name);
    created(json!({ "success": true }))
}

/// Внутреннее API: сервис сам сообщает ядру свой адрес. Доступ по общему токену.
async fn internal_register(
    State(st): State<AppState>,
    headers: HeaderMap,
    ApiJson(s): ApiJson<ServiceIn>,
) -> ApiResult {
    let sent = headers.get("x-service-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    let expected = st.service_token.as_str();
    let same = !expected.is_empty()
        && sent.len() == expected.len()
        && sent.bytes().zip(expected.bytes()).fold(0, |acc, (a, b)| acc | (a ^ b)) == 0;
    if !same {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Нужен токен сервиса"));
    }
    let name = s.name.trim();
    let url = s.url.trim().trim_end_matches('/');
    if name.is_empty() || name.chars().count() > 64 || !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(ApiError::bad("Нужны имя сервиса и адрес http(s)://"));
    }
    let db = st.db.lock().unwrap();
    let known: Option<String> = db
        .query_row("SELECT status FROM services WHERE name = ?1", [name], |r| r.get(0))
        .optional()?;
    db.execute(
        "INSERT INTO services (name, url, api_version, status) VALUES (?1, ?2, ?3, 'up')
         ON CONFLICT(name) DO UPDATE SET url = excluded.url, api_version = excluded.api_version, status = 'up'",
        params![name, url, s.api_version.trim()],
    )?;
    if known.as_deref() != Some("up") {
        audit(&db, None, "service.up", &format!("{name} {url}"));
    }
    ok(json!({ "success": true }))
}

/// Раз в 10 секунд опрашивает /health каждого сервиса и обновляет состояние в реестре.
pub async fn health_loop(st: AppState) {
    loop {
        let list: Vec<(i64, String, String, String)> = {
            let db = st.db.lock().unwrap();
            let rows = db.prepare("SELECT id, name, url, status FROM services").and_then(|mut stmt| {
                stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<Result<Vec<_>, _>>()
            });
            rows.unwrap_or_default()
        };
        for (id, name, url, old) in list {
            let up = matches!(
                st.http.get(format!("{url}/api/v1/health")).send().await,
                Ok(r) if r.status().is_success()
            );
            let new = if up { "up" } else { "down" };
            if new != old {
                let db = st.db.lock().unwrap();
                let _ = db.execute("UPDATE services SET status = ?1 WHERE id = ?2", params![new, id]);
                audit(&db, None, if up { "service.up" } else { "service.down" }, &name);
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn list_audit(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let db = st.db.lock().unwrap();
    let mut stmt = db.prepare(
        "SELECT a.id, a.created_at, COALESCE(u.username, '—'), a.action, a.details
         FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
         ORDER BY a.id DESC LIMIT 100",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "created_at": r.get::<_, String>(1)?,
                "user": r.get::<_, String>(2)?,
                "action": r.get::<_, String>(3)?,
                "details": r.get::<_, String>(4)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    ok(json!({ "success": true, "entries": rows }))
}

// ---------- заявки ----------

#[derive(Deserialize)]
struct RequestIn {
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    indicators: Vec<IndicatorIn>,
}

/// Заявку на инцидент может подать любой вошедший пользователь.
async fn create_request(State(st): State<AppState>, user: AuthUser, ApiJson(r): ApiJson<RequestIn>) -> ApiResult {
    let title = r.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(ApiError::bad("Название: от 1 до 200 символов"));
    }
    if r.description.chars().count() > 5000 {
        return Err(ApiError::bad("Описание: не длиннее 5000 символов"));
    }
    if r.indicators.len() > 20 {
        return Err(ApiError::bad("Не больше 20 индикаторов в заявке"));
    }
    let items = prepare(&r.indicators)?;
    let stored = Value::Array(items.iter().map(|(k, v)| json!({ "type": k, "value": v })).collect()).to_string();
    let db = st.db.lock().unwrap();
    db.execute(
        "INSERT INTO requests (title, description, indicators, created_by) VALUES (?1, ?2, ?3, ?4)",
        params![title, r.description.trim(), stored, user.id],
    )?;
    let id = db.last_insert_rowid();
    audit(&db, Some(user.id), "request.create", &format!("#{id} {title}"));
    created(json!({ "success": true, "request_id": id }))
}

async fn list_requests(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let db = st.db.lock().unwrap();
    // Пользователь видит только свои заявки.
    let only_author: Option<i64> = if user.is_staff() { None } else { Some(user.id) };
    let mut stmt = db.prepare(
        "SELECT r.id, r.title, r.description, r.indicators, r.status, r.created_at, a.username,
                rv.username, r.reviewed_at, r.incident_id, r.comment
         FROM requests r JOIN users a ON a.id = r.created_by
         LEFT JOIN users rv ON rv.id = r.reviewed_by
         WHERE ?1 IS NULL OR r.created_by = ?1
         ORDER BY (r.status = 'pending') DESC, r.id DESC LIMIT 500",
    )?;
    let rows = stmt
        .query_map([only_author], |r| {
            let indicators: Value =
                serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_else(|_| Value::Array(vec![]));
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "title": r.get::<_, String>(1)?,
                "description": r.get::<_, String>(2)?,
                "indicators": indicators,
                "status": r.get::<_, String>(4)?,
                "created_at": r.get::<_, String>(5)?,
                "author": r.get::<_, String>(6)?,
                "reviewer": r.get::<_, Option<String>>(7)?,
                "reviewed_at": r.get::<_, Option<String>>(8)?,
                "incident_id": r.get::<_, Option<i64>>(9)?,
                "comment": r.get::<_, String>(10)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    ok(json!({ "success": true, "requests": rows }))
}

fn already_reviewed() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "conflict", "Заявка уже рассмотрена")
}

/// Следователь принимает заявку: из неё создаётся инцидент.
async fn accept_request(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_staff()?;
    let (title, description, stored, status) = {
        let db = st.db.lock().unwrap();
        db.query_row(
            "SELECT title, description, indicators, status FROM requests WHERE id = ?1",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("Заявка"))?
    };
    if status != "pending" {
        return Err(already_reviewed());
    }
    let parsed: Vec<IndicatorIn> = serde_json::from_str(&stored).unwrap_or_default();
    let items = prepare(&parsed)?;
    let hashes = hash_indicators(&st, &items).await;

    let mut db = st.db.lock().unwrap();
    let tx = db.transaction()?;
    // Статус меняем первым: если заявку успели рассмотреть, второй инцидент не создаётся.
    let n = tx.execute(
        "UPDATE requests SET status = 'accepted', reviewed_by = ?1, reviewed_at = datetime('now')
         WHERE id = ?2 AND status = 'pending'",
        params![user.id, id],
    )?;
    if n == 0 {
        return Err(already_reviewed());
    }
    tx.execute(
        "INSERT INTO incidents (title, description, created_by, request_id) VALUES (?1, ?2, ?3, ?4)",
        params![title, description, user.id, id],
    )?;
    let incident_id = tx.last_insert_rowid();
    for ((kind, value), hash) in items.iter().zip(&hashes) {
        insert_indicator(&tx, incident_id, kind, value, hash)?;
    }
    tx.execute("UPDATE requests SET incident_id = ?1 WHERE id = ?2", params![incident_id, id])?;
    audit(&tx, Some(user.id), "request.accept", &format!("заявка #{id} -> инцидент #{incident_id}"));
    tx.commit()?;
    ok(json!({ "success": true, "incident_id": incident_id }))
}

#[derive(Deserialize)]
struct RejectIn {
    #[serde(default)]
    comment: String,
}

async fn reject_request(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(r): ApiJson<RejectIn>,
) -> ApiResult {
    user.require_staff()?;
    if r.comment.chars().count() > 1000 {
        return Err(ApiError::bad("Комментарий: не длиннее 1000 символов"));
    }
    let db = st.db.lock().unwrap();
    let known: Option<i64> = db.query_row("SELECT id FROM requests WHERE id = ?1", [id], |r| r.get(0)).optional()?;
    if known.is_none() {
        return Err(ApiError::not_found("Заявка"));
    }
    let n = db.execute(
        "UPDATE requests SET status = 'rejected', reviewed_by = ?1, reviewed_at = datetime('now'), comment = ?2
         WHERE id = ?3 AND status = 'pending'",
        params![user.id, r.comment.trim(), id],
    )?;
    if n == 0 {
        return Err(already_reviewed());
    }
    audit(&db, Some(user.id), "request.reject", &format!("заявка #{id}"));
    ok(json!({ "success": true }))
}

// ---------- пользователи (только администратор) ----------

async fn list_users(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let db = st.db.lock().unwrap();
    let mut stmt = db.prepare("SELECT id, username, email, role, created_at FROM users ORDER BY id")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "username": r.get::<_, String>(1)?,
                "email": r.get::<_, Option<String>>(2)?,
                "role": r.get::<_, String>(3)?,
                "created_at": r.get::<_, String>(4)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    ok(json!({ "success": true, "users": rows }))
}

#[derive(Deserialize)]
struct RoleIn {
    role: String,
}

async fn set_role(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(r): ApiJson<RoleIn>,
) -> ApiResult {
    user.require_admin()?;
    if !ROLES.contains(&r.role.as_str()) {
        return Err(ApiError::bad(format!("Роль: {}", ROLES.join(", "))));
    }
    if id == user.id {
        // Иначе единственный админ может случайно лишить себя доступа.
        return Err(ApiError::bad("Свою роль изменить нельзя"));
    }
    let db = st.db.lock().unwrap();
    let name: Option<String> =
        db.query_row("SELECT username FROM users WHERE id = ?1", [id], |r| r.get(0)).optional()?;
    let name = name.ok_or_else(|| ApiError::not_found("Пользователь"))?;
    db.execute("UPDATE users SET role = ?1 WHERE id = ?2", params![r.role, id])?;
    audit(&db, Some(user.id), "user.role", &format!("{name} -> {}", r.role));
    ok(json!({ "success": true }))
}

// ---------- панель, поиск, страница индикатора, граф ----------

async fn stats(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let db = st.db.lock().unwrap();
    // Следователь и админ видят все заявки в очереди, пользователь — только свои.
    let pending: i64 = if user.is_staff() {
        db.query_row("SELECT COUNT(*) FROM requests WHERE status = 'pending'", [], |r| r.get(0))?
    } else {
        db.query_row(
            "SELECT COUNT(*) FROM requests WHERE status = 'pending' AND created_by = ?1",
            [user.id],
            |r| r.get(0),
        )?
    };
    let one = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0));
    ok(json!({
        "success": true,
        "incidents": one("SELECT COUNT(*) FROM incidents")?,
        "open": one("SELECT COUNT(*) FROM incidents WHERE status = 'open'")?,
        "indicators": one("SELECT COUNT(*) FROM (SELECT DISTINCT type, value FROM indicators)")?,
        "links": one(
            "SELECT COUNT(*) FROM (SELECT DISTINCT a.incident_id, b.incident_id FROM indicators a
             JOIN indicators b ON a.type = b.type AND a.value = b.value AND a.incident_id < b.incident_id)"
        )?,
        "services_up": one("SELECT COUNT(*) FROM services WHERE status = 'up'")?,
        "services": one("SELECT COUNT(*) FROM services")?,
        "pending_requests": pending,
    }))
}

#[derive(Deserialize)]
struct SearchQ {
    #[serde(default)]
    q: String,
}

async fn search(State(st): State<AppState>, _user: AuthUser, Query(p): Query<SearchQ>) -> ApiResult {
    let q = p.q.trim().to_lowercase();
    if q.chars().count() < 2 {
        return ok(json!({ "success": true, "incidents": [], "indicators": [] }));
    }
    let digits: String = q.chars().filter(|c| c.is_ascii_digit()).collect();
    let id_query = q.trim_start_matches('#').parse::<i64>().ok();
    let db = st.db.lock().unwrap();

    // Сравниваем в Rust: LIKE в SQLite не умеет кириллицу без учёта регистра.
    let mut stmt = db.prepare("SELECT id, title, status FROM incidents ORDER BY id DESC LIMIT 5000")?;
    let mut incidents = Vec::new();
    let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
    for row in rows {
        let (id, title, status) = row?;
        if Some(id) == id_query || title.to_lowercase().contains(&q) {
            incidents.push(json!({ "id": id, "title": title, "status": status }));
            if incidents.len() == 8 {
                break;
            }
        }
    }

    let mut stmt = db.prepare(
        "SELECT type, value, COUNT(DISTINCT incident_id) FROM indicators
         GROUP BY type, value ORDER BY 3 DESC, MAX(id) DESC LIMIT 20000",
    )?;
    let mut indicators = Vec::new();
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
    for row in rows {
        let (kind, value, count) = row?;
        let by_digits = kind == "phone" && digits.len() >= 4 && value.contains(&digits);
        if by_digits || value.to_lowercase().contains(&q) {
            indicators.push(json!({ "type": kind, "value": value, "incidents": count }));
            if indicators.len() == 12 {
                break;
            }
        }
    }
    ok(json!({ "success": true, "incidents": incidents, "indicators": indicators }))
}

#[derive(Deserialize)]
struct IndicatorQ {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    value: String,
}

async fn indicator_page(State(st): State<AppState>, _user: AuthUser, Query(p): Query<IndicatorQ>) -> ApiResult {
    let db = st.db.lock().unwrap();
    let mut stmt = db.prepare(
        "SELECT inc.id, inc.title, inc.status, inc.created_at, x.hash
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         WHERE x.type = ?1 AND x.value = ?2 ORDER BY inc.id DESC",
    )?;
    let mut sha = String::new();
    let mut incidents = Vec::new();
    let rows = stmt.query_map(params![p.kind, p.value], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?))
    })?;
    for row in rows {
        let (id, title, status, created_at, hash) = row?;
        sha = hash;
        incidents.push(json!({ "id": id, "title": title, "status": status, "created_at": created_at }));
    }
    if incidents.is_empty() {
        return Err(ApiError::not_found("Индикатор"));
    }
    let mut stmt = db.prepare(
        "SELECT y.type, y.value, COUNT(DISTINCT y.incident_id)
         FROM indicators x JOIN indicators y
           ON y.incident_id = x.incident_id AND NOT (y.type = x.type AND y.value = x.value)
         WHERE x.type = ?1 AND x.value = ?2
         GROUP BY y.type, y.value ORDER BY 3 DESC, y.value LIMIT 50",
    )?;
    let related = stmt
        .query_map(params![p.kind, p.value], |r| {
            Ok(json!({
                "type": r.get::<_, String>(0)?,
                "value": r.get::<_, String>(1)?,
                "incidents": r.get::<_, i64>(2)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    ok(json!({
        "success": true,
        "indicator": { "type": p.kind, "value": p.value, "sha256": sha },
        "incidents": incidents,
        "related": related,
    }))
}

/// Граф «инцидент — индикатор» для визуализатора. Пока строит ядро по точным
/// совпадениям; позже эту работу заберёт Graph Engine.
async fn graph(State(st): State<AppState>, _user: AuthUser) -> ApiResult {
    let db = st.db.lock().unwrap();
    let mut stmt = db.prepare(
        "SELECT x.incident_id, inc.title, inc.status, x.type, x.value
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         ORDER BY x.id DESC LIMIT ?1",
    )?;
    let mut incidents: BTreeMap<i64, Value> = BTreeMap::new();
    let mut indicators: BTreeMap<String, (String, String, i64)> = BTreeMap::new();
    let mut edges = Vec::new();
    let mut count = 0i64;
    let rows = stmt.query_map([MAX_GRAPH_ROWS], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?))
    })?;
    for row in rows {
        let (id, title, status, kind, value) = row?;
        count += 1;
        let inc_id = format!("i:{id}");
        let ind_id = format!("x:{kind}:{value}");
        incidents.entry(id).or_insert_with(|| {
            json!({ "id": inc_id, "kind": "incident", "ref": id, "label": title, "status": status })
        });
        indicators.entry(ind_id.clone()).or_insert_with(|| (kind, value, 0)).2 += 1;
        edges.push(json!({ "source": inc_id, "target": ind_id }));
    }
    let mut nodes: Vec<Value> = incidents.into_values().collect();
    nodes.extend(indicators.into_iter().map(|(id, (kind, value, degree))| {
        json!({ "id": id, "kind": "indicator", "type": kind, "label": value, "degree": degree })
    }));
    ok(json!({ "success": true, "nodes": nodes, "edges": edges, "truncated": count >= MAX_GRAPH_ROWS }))
}

async fn health() -> ApiResult {
    ok(json!({ "success": true, "service": "tip-core", "version": env!("CARGO_PKG_VERSION") }))
}

async fn api_not_found() -> ApiError {
    ApiError::not_found("Маршрут API")
}

// ---------- сборка приложения ----------

pub fn build_app(state: AppState, web_dir: &str) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/me", get(me))
        .route("/incidents", get(list_incidents).post(create_incident))
        .route("/incidents/{id}", get(get_incident).patch(update_incident).delete(delete_incident))
        .route("/incidents/{id}/indicators/{indicator_id}", delete(delete_indicator))
        .route("/requests", get(list_requests).post(create_request))
        .route("/requests/{id}/accept", post(accept_request))
        .route("/requests/{id}/reject", post(reject_request))
        .route("/users", get(list_users))
        .route("/users/{id}", patch(set_role))
        .route("/incidents/{id}/indicators", post(add_indicator))
        .route("/services", get(list_services).post(register_service))
        .route("/audit", get(list_audit))
        .route("/stats", get(stats))
        .route("/search", get(search))
        .route("/indicator", get(indicator_page))
        .route("/graph", get(graph))
        .route("/internal/services/register", post(internal_register))
        .fallback(api_not_found);
    Router::new()
        .nest("/api/v1", api)
        .fallback_service(ServeDir::new(web_dir))
        .layer(RequestBodyLimitLayer::new(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(10),
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn phone_forms_match() {
        assert_eq!(normalize("phone", "8 (777) 123-45-67").unwrap(), "+77771234567");
        assert_eq!(normalize("phone", "+7 777 123 45 67").unwrap(), "+77771234567");
        assert!(normalize("phone", "123").is_err());
    }

    #[test]
    fn domain_is_cleaned() {
        assert_eq!(normalize("domain", "https://WWW.Example.kz/login?x=1").unwrap(), "example.kz");
        assert!(normalize("domain", "not a domain").is_err());
    }

    #[test]
    fn unknown_type_rejected() {
        assert!(normalize("passport", "123").is_err());
        assert!(normalize("other", "   ").is_err());
    }
}
