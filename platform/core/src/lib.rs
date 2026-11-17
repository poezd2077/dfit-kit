//! Ядро Threat Intelligence Platform: веб-сервер, API /api/v1, пользователи,
//! инциденты, заявки, реестр сервисов и журнал действий.
//! База PostgreSQL принадлежит только ядру.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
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
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnection, PgPool, PgPoolOptions};
use sqlx::Connection as _;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::ServeDir;
use tower_http::timeout::TimeoutLayer;

const SESSION_DAYS: i64 = 7;
const MAX_BODY: usize = 64 * 1024;
/// Сколько чужих индикаторов ядро отправляет в Search Service за один запрос.
const MAX_CANDIDATES: i64 = 5000;
/// Сколько связей «инцидент — индикатор» отдаём визуализатору.
const MAX_GRAPH_ROWS: i64 = 5000;
/// Сколько связей участвует в поиске сетей (Graph Engine).
const MAX_NETWORK_EDGES: i64 = 100_000;
const INDICATOR_TYPES: [&str; 5] = ["phone", "domain", "url", "email", "other"];
/// Роли: admin — всё, включая сервисы и пользователей; investigator (следователь) —
/// ведёт инциденты и рассматривает заявки; user — смотрит и подаёт заявки.
const ROLES: [&str; 3] = ["admin", "investigator", "user"];

/// Время из базы в виде строки «2026-11-15 12:20:46» (UTC).
fn ts(column: &str) -> String {
    format!("to_char({column} AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')")
}
const NOW_EPOCH: &str = "extract(epoch from now())::bigint";

#[derive(Clone)]
pub struct AppState {
    db: PgPool,
    http: reqwest::Client,
    /// Общий токен ядра и сервисов. Пустой — внутреннее API закрыто.
    service_token: Arc<String>,
    /// Почта администратора. Задана — админом становится только учётная запись
    /// с этой почтой; не задана — первый зарегистрированный пользователь.
    admin_email: Arc<Option<String>>,
    /// Последний разбор графа на сети. Пересчитывается, когда меняются индикаторы.
    analysis: Arc<tokio::sync::Mutex<Option<(String, Arc<Analysis>)>>>,
}

impl AppState {
    pub fn new(db: PgPool, service_token: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("HTTP-клиент");
        Self {
            db,
            http,
            service_token: Arc::new(service_token),
            admin_email: Arc::new(None),
            analysis: Arc::new(tokio::sync::Mutex::new(None)),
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

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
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

/// Подключение к PostgreSQL. `schema` — отдельная схема внутри базы:
/// нужна тестам, чтобы каждый работал со своими таблицами.
pub async fn connect(url: &str, schema: Option<&str>) -> Result<PgPool, sqlx::Error> {
    let schema = schema.map(str::to_owned);
    if let Some(s) = &schema {
        let mut conn = PgConnection::connect(url).await?;
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{s}\"")).execute(&mut conn).await?;
        conn.close().await?;
    }
    PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(move |conn, _| {
            let schema = schema.clone();
            Box::pin(async move {
                if let Some(s) = schema {
                    sqlx::query(&format!("SET search_path TO \"{s}\"")).execute(&mut *conn).await?;
                }
                Ok(())
            })
        })
        .connect(url)
        .await
}

/// Создаёт и обновляет таблицы (миграции из core/migrations).
pub async fn init_db(db: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(db).await
}

/// Новый пароль для учётной записи (по логину или почте). Все её сессии
/// закрываются. Возвращает логин или текст ошибки.
pub async fn set_password(db: &PgPool, login: &str, password: &str) -> Result<String, String> {
    if password.chars().count() < 8 {
        return Err("Пароль: не короче 8 символов".into());
    }
    let mut c = db.acquire().await.map_err(|e| e.to_string())?;
    let row: Option<(i64, String)> =
        sqlx::query_as("SELECT id, username FROM users WHERE username = $1 OR email = lower($1)")
            .bind(login.trim())
            .fetch_optional(&mut *c)
            .await
            .map_err(|e| e.to_string())?;
    let (id, username) = row.ok_or_else(|| format!("Учётная запись «{}» не найдена", login.trim()))?;
    let hash = hash_password(password).map_err(|_| "Не удалось посчитать хеш пароля".to_string())?;
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(hash)
        .bind(id)
        .execute(&mut *c)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(id)
        .execute(&mut *c)
        .await
        .map_err(|e| e.to_string())?;
    audit(&mut c, None, "user.password_reset", &username).await;
    Ok(username)
}

/// Для перенесённой базы: если почта администратора ещё никому не принадлежит,
/// а админ без почты ровно один — записываем её ему.
pub async fn claim_admin_email(db: &PgPool, email: &str) -> Result<bool, sqlx::Error> {
    let email = email.trim().to_lowercase();
    if email.is_empty() {
        return Ok(false);
    }
    let taken: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(db)
        .await?;
    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND email IS NULL")
        .fetch_one(db)
        .await?;
    if taken > 0 || admins != 1 {
        return Ok(false);
    }
    sqlx::query("UPDATE users SET email = $1 WHERE role = 'admin' AND email IS NULL")
        .bind(&email)
        .execute(db)
        .await?;
    Ok(true)
}

fn hash_password(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Внутренняя ошибка"))
}

async fn audit(c: &mut PgConnection, user_id: Option<i64>, action: &str, details: &str) {
    let res = sqlx::query("INSERT INTO audit_log (user_id, action, details) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(action)
        .bind(details)
        .execute(&mut *c)
        .await;
    if let Err(e) = res {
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

async fn insert_indicator(
    c: &mut PgConnection,
    incident_id: i64,
    kind: &str,
    value: &str,
    hash: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO indicators (incident_id, type, value, hash) VALUES ($1, $2, $3, $4)
         ON CONFLICT (incident_id, type, value) DO NOTHING",
    )
    .bind(incident_id)
    .bind(kind)
    .bind(value)
    .bind(hash)
    .execute(&mut *c)
    .await?;
    Ok(())
}

// ---------- вызовы микросервисов ----------

/// Адрес сервиса из реестра, если он не помечен как упавший.
async fn service_url(st: &AppState, name: &str) -> Option<String> {
    sqlx::query_scalar("SELECT url FROM services WHERE name = $1 AND status <> 'down'")
        .bind(name)
        .fetch_optional(&st.db)
        .await
        .ok()
        .flatten()
}

/// POST к сервису по внутреннему API. None — сервиса нет или он не ответил:
/// ядро тогда справляется само.
async fn call_service(st: &AppState, name: &str, path: &str, body: &Value) -> Option<Value> {
    call_service_within(st, name, path, body, Duration::from_secs(2)).await
}

/// То же, но со своим пределом ожидания: разбор большого графа идёт дольше двух секунд.
async fn call_service_within(st: &AppState, name: &str, path: &str, body: &Value, limit: Duration) -> Option<Value> {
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
        let row: Option<(i64, String, String, Option<String>)> = sqlx::query_as(&format!(
            "SELECT u.id, u.username, u.role, u.email FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = $1 AND s.expires_at > {NOW_EPOCH}"
        ))
        .bind(&token_hash)
        .fetch_optional(&state.db)
        .await?;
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
    let hash = hash_password(&c.password)?;

    let mut db = st.db.acquire().await?;
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&mut *db).await?;
    let is_admin = match st.admin_email.as_deref() {
        Some(admin) => email == admin,
        None => users == 0,
    };
    let role = if is_admin { "admin" } else { "user" };
    let res: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "INSERT INTO users (username, email, password_hash, role) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(&username)
    .bind(&email)
    .bind(&hash)
    .bind(role)
    .fetch_one(&mut *db)
    .await;
    let id = match res {
        Ok(id) => id,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(ApiError::new(StatusCode::CONFLICT, "conflict", "Логин или почта уже заняты"));
        }
        Err(e) => return Err(e.into()),
    };
    audit(&mut db, Some(id), "user.register", &username).await;
    created(json!({ "success": true, "user": { "id": id, "username": username, "email": email, "role": role } }))
}

async fn login(State(st): State<AppState>, ApiJson(c): ApiJson<Credentials>) -> ApiResult {
    let wrong = || ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Неверный логин или пароль");
    let mut db = st.db.acquire().await?;
    let row: Option<(i64, String, String, String)> = sqlx::query_as(
        "SELECT id, username, role, password_hash FROM users WHERE username = $1 OR email = lower($1)",
    )
    .bind(c.username.trim())
    .fetch_optional(&mut *db)
    .await?;
    let Some((id, username, role, hash)) = row else {
        audit(&mut db, None, "login.failed", c.username.trim()).await;
        return Err(wrong());
    };
    let verified = PasswordHash::new(&hash)
        .map(|parsed| Argon2::default().verify_password(c.password.as_bytes(), &parsed).is_ok())
        .unwrap_or(false);
    if !verified {
        audit(&mut db, Some(id), "login.failed", &username).await;
        return Err(wrong());
    }
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    sqlx::query(&format!("DELETE FROM sessions WHERE expires_at <= {NOW_EPOCH}"))
        .execute(&mut *db)
        .await?;
    sqlx::query(&format!(
        "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, {NOW_EPOCH} + $3)"
    ))
    .bind(sha256_hex(&token))
    .bind(id)
    .bind(SESSION_DAYS * 86400)
    .execute(&mut *db)
    .await?;
    audit(&mut db, Some(id), "login.ok", &username).await;
    ok(json!({
        "success": true,
        "token": token,
        "user": { "id": id, "username": username, "role": role }
    }))
}

async fn logout(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let mut db = st.db.acquire().await?;
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(&user.token_hash)
        .execute(&mut *db)
        .await?;
    audit(&mut db, Some(user.id), "logout", &user.username).await;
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
    let rows: Vec<(i64, String, String, String, String, i64, i64)> = sqlx::query_as(&format!(
        "SELECT i.id, i.title, i.status, {created}, u.username,
                (SELECT COUNT(*) FROM indicators x WHERE x.incident_id = i.id),
                (SELECT COUNT(DISTINCT b.incident_id) FROM indicators a
                   JOIN indicators b ON b.type = a.type AND b.value = a.value
                                    AND b.incident_id <> a.incident_id
                  WHERE a.incident_id = i.id)
         FROM incidents i JOIN users u ON u.id = i.created_by
         ORDER BY i.id DESC",
        created = ts("i.created_at")
    ))
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, status, created_at, created_by, indicators, matches)| {
            json!({
                "id": id, "title": title, "status": status, "created_at": created_at,
                "created_by": created_by, "indicator_count": indicators, "match_count": matches,
            })
        })
        .collect();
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
    let mut tx = st.db.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO incidents (title, description, created_by) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(title)
    .bind(inc.description.trim())
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await?;
    for ((kind, value), hash) in items.iter().zip(&hashes) {
        insert_indicator(&mut tx, id, kind, value, hash).await?;
    }
    audit(&mut tx, Some(user.id), "incident.create", &format!("#{id} {title}")).await;
    tx.commit().await?;
    created(json!({ "success": true, "incident_id": id }))
}

async fn incident_exists(c: &mut PgConnection, id: i64) -> Result<(), ApiError> {
    let found: Option<i64> = sqlx::query_scalar("SELECT id FROM incidents WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *c)
        .await?;
    found.map(|_| ()).ok_or_else(|| ApiError::not_found("Инцидент"))
}

/// Запасной поиск внутри ядра: только точные совпадения. Работает, когда
/// Search Service не подключён или не отвечает.
async fn find_matches(db: &PgPool, id: i64) -> Result<Vec<Value>, ApiError> {
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT b.incident_id, inc.title, a.type, a.value
         FROM indicators a
         JOIN indicators b ON b.type = a.type AND b.value = a.value
                          AND b.incident_id <> a.incident_id
         JOIN incidents inc ON inc.id = b.incident_id
         WHERE a.incident_id = $1
         ORDER BY b.incident_id",
    )
    .bind(id)
    .fetch_all(db)
    .await?;
    let mut grouped: BTreeMap<i64, (String, Vec<Value>)> = BTreeMap::new();
    for (other, title, kind, value) in rows {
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
    let row: Option<(i64, String, String, String, String, String, Option<i64>)> = sqlx::query_as(&format!(
        "SELECT i.id, i.title, i.description, i.status, {created}, u.username, i.request_id
         FROM incidents i JOIN users u ON u.id = i.created_by WHERE i.id = $1",
        created = ts("i.created_at")
    ))
    .bind(id)
    .fetch_optional(&st.db)
    .await?;
    let (iid, title, description, status, created_at, created_by, request_id) =
        row.ok_or_else(|| ApiError::not_found("Инцидент"))?;
    let incident = json!({
        "id": iid, "title": title, "description": description, "status": status,
        "created_at": created_at, "created_by": created_by, "request_id": request_id,
    });

    let rows: Vec<(i64, String, String, String)> =
        sqlx::query_as("SELECT id, type, value, hash FROM indicators WHERE incident_id = $1 ORDER BY id")
            .bind(id)
            .fetch_all(&st.db)
            .await?;
    let indicators: Vec<Value> = rows
        .into_iter()
        .map(|(id, kind, value, hash)| json!({ "id": id, "type": kind, "value": value, "sha256": hash }))
        .collect();

    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT x.incident_id, x.type, x.value, inc.title
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         WHERE x.incident_id <> $1 ORDER BY x.id DESC LIMIT $2",
    )
    .bind(id)
    .bind(MAX_CANDIDATES)
    .fetch_all(&st.db)
    .await?;
    let mut titles: HashMap<i64, String> = HashMap::new();
    let mut candidates = Vec::with_capacity(rows.len());
    for (other, kind, value, title) in rows {
        titles.insert(other, title);
        candidates.push(json!({ "incident_id": other, "type": kind, "value": value }));
    }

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
        None => (find_matches(&st.db, id).await?, "core"),
    };
    // Сеть, в которую входит инцидент (если в ней больше одного инцидента).
    let analysis = analysis(&st).await?;
    let network = analysis.network_of.get(&id).and_then(|net| {
        let size = analysis.clusters.iter().find(|c| c.id == *net)?.incidents.len();
        (size > 1).then(|| json!({ "id": net, "incidents": size }))
    });
    ok(json!({
        "success": true,
        "incident": incident,
        "indicators": indicators,
        "matches": matches,
        "matches_source": source,
        "network": network,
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
    let mut tx = st.db.begin().await?;
    incident_exists(&mut tx, id).await?;
    let mut changed = Vec::new();
    if let Some(t) = title {
        sqlx::query("UPDATE incidents SET title = $1 WHERE id = $2").bind(t).bind(id).execute(&mut *tx).await?;
        changed.push("название".to_string());
    }
    if let Some(d) = p.description.as_deref() {
        sqlx::query("UPDATE incidents SET description = $1 WHERE id = $2")
            .bind(d.trim())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        changed.push("описание".to_string());
    }
    if let Some(s) = p.status.as_deref() {
        sqlx::query("UPDATE incidents SET status = $1 WHERE id = $2").bind(s).bind(id).execute(&mut *tx).await?;
        changed.push(format!("статус -> {s}"));
    }
    if !changed.is_empty() {
        audit(&mut tx, Some(user.id), "incident.update", &format!("#{id}: {}", changed.join(", "))).await;
    }
    tx.commit().await?;
    ok(json!({ "success": true }))
}

async fn delete_indicator(
    State(st): State<AppState>,
    user: AuthUser,
    Path((id, indicator_id)): Path<(i64, i64)>,
) -> ApiResult {
    user.require_staff()?;
    let mut db = st.db.acquire().await?;
    let n = sqlx::query("DELETE FROM indicators WHERE id = $1 AND incident_id = $2")
        .bind(indicator_id)
        .bind(id)
        .execute(&mut *db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("Индикатор"));
    }
    audit(&mut db, Some(user.id), "indicator.delete", &format!("#{id}")).await;
    ok(json!({ "success": true }))
}

/// Удаление инцидента целиком — только администратор.
async fn delete_incident(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_admin()?;
    let mut tx = st.db.begin().await?;
    incident_exists(&mut tx, id).await?;
    // Индикаторы удаляются вместе с инцидентом (ON DELETE CASCADE).
    sqlx::query("DELETE FROM incidents WHERE id = $1").bind(id).execute(&mut *tx).await?;
    audit(&mut tx, Some(user.id), "incident.delete", &format!("#{id}")).await;
    tx.commit().await?;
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
    let mut db = st.db.acquire().await?;
    incident_exists(&mut db, id).await?;
    insert_indicator(&mut db, id, &items[0].0, &items[0].1, &hashes[0]).await?;
    audit(&mut db, Some(user.id), "indicator.add", &format!("#{id} {}", ind.kind)).await;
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

async fn list_audit(State(st): State<AppState>, user: AuthUser) -> ApiResult {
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
    let mut db = st.db.acquire().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO requests (title, description, indicators, created_by) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(title)
    .bind(r.description.trim())
    .bind(stored)
    .bind(user.id)
    .fetch_one(&mut *db)
    .await?;
    audit(&mut db, Some(user.id), "request.create", &format!("#{id} {title}")).await;
    created(json!({ "success": true, "request_id": id }))
}

type RequestRow = (
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<i64>,
    String,
);

async fn list_requests(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    // Пользователь видит только свои заявки.
    let only_author: Option<i64> = if user.is_staff() { None } else { Some(user.id) };
    let rows: Vec<RequestRow> = sqlx::query_as(&format!(
        "SELECT r.id, r.title, r.description, r.indicators, r.status, {created}, a.username,
                rv.username, {reviewed}, r.incident_id, r.comment
         FROM requests r JOIN users a ON a.id = r.created_by
         LEFT JOIN users rv ON rv.id = r.reviewed_by
         WHERE $1::bigint IS NULL OR r.created_by = $1
         ORDER BY (r.status = 'pending') DESC, r.id DESC LIMIT 500",
        created = ts("r.created_at"),
        reviewed = ts("r.reviewed_at")
    ))
    .bind(only_author)
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, description, indicators, status, created_at, author, reviewer, reviewed_at, incident_id, comment)| {
            let indicators: Value = serde_json::from_str(&indicators).unwrap_or_else(|_| Value::Array(vec![]));
            json!({
                "id": id, "title": title, "description": description, "indicators": indicators,
                "status": status, "created_at": created_at, "author": author, "reviewer": reviewer,
                "reviewed_at": reviewed_at, "incident_id": incident_id, "comment": comment,
            })
        })
        .collect();
    ok(json!({ "success": true, "requests": rows }))
}

fn already_reviewed() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "conflict", "Заявка уже рассмотрена")
}

/// Следователь принимает заявку: из неё создаётся инцидент.
async fn accept_request(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_staff()?;
    let row: Option<(String, String, String, String)> =
        sqlx::query_as("SELECT title, description, indicators, status FROM requests WHERE id = $1")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let (title, description, stored, status) = row.ok_or_else(|| ApiError::not_found("Заявка"))?;
    if status != "pending" {
        return Err(already_reviewed());
    }
    let parsed: Vec<IndicatorIn> = serde_json::from_str(&stored).unwrap_or_default();
    let items = prepare(&parsed)?;
    let hashes = hash_indicators(&st, &items).await;

    let mut tx = st.db.begin().await?;
    // Статус меняем первым: если заявку успели рассмотреть, второй инцидент не создаётся.
    let n = sqlx::query(
        "UPDATE requests SET status = 'accepted', reviewed_by = $1, reviewed_at = now()
         WHERE id = $2 AND status = 'pending'",
    )
    .bind(user.id)
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(already_reviewed());
    }
    let incident_id: i64 = sqlx::query_scalar(
        "INSERT INTO incidents (title, description, created_by, request_id) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(&title)
    .bind(&description)
    .bind(user.id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    for ((kind, value), hash) in items.iter().zip(&hashes) {
        insert_indicator(&mut tx, incident_id, kind, value, hash).await?;
    }
    sqlx::query("UPDATE requests SET incident_id = $1 WHERE id = $2")
        .bind(incident_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit(&mut tx, Some(user.id), "request.accept", &format!("заявка #{id} -> инцидент #{incident_id}")).await;
    tx.commit().await?;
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
    let mut db = st.db.acquire().await?;
    let known: Option<i64> = sqlx::query_scalar("SELECT id FROM requests WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *db)
        .await?;
    if known.is_none() {
        return Err(ApiError::not_found("Заявка"));
    }
    let n = sqlx::query(
        "UPDATE requests SET status = 'rejected', reviewed_by = $1, reviewed_at = now(), comment = $2
         WHERE id = $3 AND status = 'pending'",
    )
    .bind(user.id)
    .bind(r.comment.trim())
    .bind(id)
    .execute(&mut *db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(already_reviewed());
    }
    audit(&mut db, Some(user.id), "request.reject", &format!("заявка #{id}")).await;
    ok(json!({ "success": true }))
}

// ---------- пользователи (только администратор) ----------

async fn list_users(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let rows: Vec<(i64, String, Option<String>, String, String)> = sqlx::query_as(&format!(
        "SELECT id, username, email, role, {created} FROM users ORDER BY id",
        created = ts("created_at")
    ))
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, username, email, role, created_at)| {
            json!({ "id": id, "username": username, "email": email, "role": role, "created_at": created_at })
        })
        .collect();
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
    let mut db = st.db.acquire().await?;
    let name: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *db)
        .await?;
    let name = name.ok_or_else(|| ApiError::not_found("Пользователь"))?;
    sqlx::query("UPDATE users SET role = $1 WHERE id = $2").bind(&r.role).bind(id).execute(&mut *db).await?;
    audit(&mut db, Some(user.id), "user.role", &format!("{name} -> {}", r.role)).await;
    ok(json!({ "success": true }))
}

// ---------- панель, поиск, страница индикатора, граф ----------

async fn stats(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let mut db = st.db.acquire().await?;
    // Следователь и админ видят все заявки в очереди, пользователь — только свои.
    let only_author: Option<i64> = if user.is_staff() { None } else { Some(user.id) };
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM requests WHERE status = 'pending' AND ($1::bigint IS NULL OR created_by = $1)",
    )
    .bind(only_author)
    .fetch_one(&mut *db)
    .await?;
    let mut counts = Vec::new();
    for sql in [
        "SELECT COUNT(*) FROM incidents",
        "SELECT COUNT(*) FROM incidents WHERE status = 'open'",
        "SELECT COUNT(*) FROM (SELECT DISTINCT type, value FROM indicators) AS t",
        "SELECT COUNT(*) FROM (SELECT DISTINCT a.incident_id, b.incident_id FROM indicators a
         JOIN indicators b ON a.type = b.type AND a.value = b.value AND a.incident_id < b.incident_id) AS t",
        "SELECT COUNT(*) FROM services WHERE status = 'up'",
        "SELECT COUNT(*) FROM services",
    ] {
        counts.push(sqlx::query_scalar::<_, i64>(sql).fetch_one(&mut *db).await?);
    }
    let by_type: Vec<(String, i64)> = sqlx::query_as(
        "SELECT type, COUNT(*) FROM (SELECT DISTINCT type, value FROM indicators) AS t
         GROUP BY type ORDER BY 2 DESC, type",
    )
    .fetch_all(&mut *db)
    .await?;
    // Индикаторы, которые встречаются в нескольких инцидентах: узлы сетей.
    let top: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT type, value, COUNT(DISTINCT incident_id) FROM indicators
         GROUP BY type, value HAVING COUNT(DISTINCT incident_id) > 1
         ORDER BY 3 DESC, value LIMIT 8",
    )
    .fetch_all(&mut *db)
    .await?;
    ok(json!({
        "success": true,
        "by_type": by_type.into_iter().map(|(t, c)| json!({ "type": t, "count": c })).collect::<Vec<_>>(),
        "top_indicators": top
            .into_iter()
            .map(|(t, v, c)| json!({ "type": t, "value": v, "incidents": c }))
            .collect::<Vec<_>>(),
        "incidents": counts[0],
        "open": counts[1],
        "indicators": counts[2],
        "links": counts[3],
        "services_up": counts[4],
        "services": counts[5],
        "pending_requests": pending,
    }))
}

#[derive(Deserialize)]
struct SearchQ {
    #[serde(default)]
    q: String,
}

/// Экранирует спецсимволы LIKE, чтобы «%» и «_» в запросе искались как текст.
fn like_pattern(q: &str) -> String {
    format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

async fn search(State(st): State<AppState>, _user: AuthUser, Query(p): Query<SearchQ>) -> ApiResult {
    let q = p.q.trim();
    if q.chars().count() < 2 {
        return ok(json!({ "success": true, "incidents": [], "indicators": [] }));
    }
    let pattern = like_pattern(q);
    let digits: String = q.chars().filter(|c| c.is_ascii_digit()).collect();
    // Телефон ищем по одним цифрам: «777 123» найдёт +7 777 123…
    let digits_pattern = if digits.len() >= 4 { format!("%{digits}%") } else { String::new() };
    let id_query = q.trim_start_matches('#').parse::<i64>().unwrap_or(-1);

    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, title, status FROM incidents
         WHERE id = $1 OR title ILIKE $2
         ORDER BY (id = $1) DESC, id DESC LIMIT 8",
    )
    .bind(id_query)
    .bind(&pattern)
    .fetch_all(&st.db)
    .await?;
    let incidents: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, status)| json!({ "id": id, "title": title, "status": status }))
        .collect();

    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT type, value, COUNT(DISTINCT incident_id) FROM indicators
         WHERE value ILIKE $1 OR (type = 'phone' AND $2 <> '' AND value LIKE $2)
         GROUP BY type, value ORDER BY 3 DESC, MAX(id) DESC LIMIT 12",
    )
    .bind(&pattern)
    .bind(&digits_pattern)
    .fetch_all(&st.db)
    .await?;
    let indicators: Vec<Value> = rows
        .into_iter()
        .map(|(kind, value, count)| json!({ "type": kind, "value": value, "incidents": count }))
        .collect();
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
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(&format!(
        "SELECT inc.id, inc.title, inc.status, {created}, x.hash
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         WHERE x.type = $1 AND x.value = $2 ORDER BY inc.id DESC",
        created = ts("inc.created_at")
    ))
    .bind(&p.kind)
    .bind(&p.value)
    .fetch_all(&st.db)
    .await?;
    if rows.is_empty() {
        return Err(ApiError::not_found("Индикатор"));
    }
    let sha = rows[0].4.clone();
    let incidents: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, status, created_at, _)| {
            json!({ "id": id, "title": title, "status": status, "created_at": created_at })
        })
        .collect();
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT y.type, y.value, COUNT(DISTINCT y.incident_id)
         FROM indicators x JOIN indicators y
           ON y.incident_id = x.incident_id AND NOT (y.type = x.type AND y.value = x.value)
         WHERE x.type = $1 AND x.value = $2
         GROUP BY y.type, y.value ORDER BY 3 DESC, y.value LIMIT 50",
    )
    .bind(&p.kind)
    .bind(&p.value)
    .fetch_all(&st.db)
    .await?;
    let related: Vec<Value> = rows
        .into_iter()
        .map(|(kind, value, count)| json!({ "type": kind, "value": value, "incidents": count }))
        .collect();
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
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT x.incident_id, inc.title, inc.status, x.type, x.value
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         ORDER BY x.id DESC LIMIT $1",
    )
    .bind(MAX_GRAPH_ROWS)
    .fetch_all(&st.db)
    .await?;
    let truncated = rows.len() as i64 >= MAX_GRAPH_ROWS;
    let analysis = analysis(&st).await?;
    let mut incidents: BTreeMap<i64, Value> = BTreeMap::new();
    let mut indicators: BTreeMap<String, (String, String, i64)> = BTreeMap::new();
    let mut edges = Vec::with_capacity(rows.len());
    for (id, title, status, kind, value) in rows {
        let inc_id = format!("i:{id}");
        let ind_id = format!("x:{kind}:{value}");
        incidents.entry(id).or_insert_with(|| {
            json!({ "id": inc_id, "kind": "incident", "ref": id, "label": title, "status": status,
                    "network": analysis.network_of.get(&id) })
        });
        indicators.entry(ind_id.clone()).or_insert_with(|| (kind, value, 0)).2 += 1;
        edges.push(json!({ "source": inc_id, "target": ind_id }));
    }
    let mut nodes: Vec<Value> = incidents.into_values().collect();
    nodes.extend(indicators.into_iter().map(|(id, (kind, value, degree))| {
        json!({ "id": id, "kind": "indicator", "type": kind, "label": value, "degree": degree })
    }));
    ok(json!({
        "success": true, "nodes": nodes, "edges": edges, "truncated": truncated,
        "networks_source": analysis.source,
    }))
}

// ---------- сети мошенников (Graph Engine) ----------

struct Cluster {
    id: i64,
    incidents: Vec<i64>,
    indicators: Vec<Value>,
}

pub struct Analysis {
    /// Кто считал: "graph-service" или "core" (запасной расчёт).
    source: &'static str,
    clusters: Vec<Cluster>,
    bridges: Vec<Value>,
    network_of: HashMap<i64, i64>,
}

async fn load_edges(db: &PgPool) -> Result<Vec<(i64, String, String)>, ApiError> {
    Ok(sqlx::query_as("SELECT incident_id, type, value FROM indicators ORDER BY id DESC LIMIT $1")
        .bind(MAX_NETWORK_EDGES)
        .fetch_all(db)
        .await?)
}

fn edges_json(edges: &[(i64, String, String)]) -> Vec<Value> {
    edges.iter().map(|(i, k, v)| json!({ "incident_id": i, "type": k, "value": v })).collect()
}

/// Запасной расчёт без Graph Engine: сеть — это всё, что связано общими
/// индикаторами (связная компонента). Грубее, чем сообщества, и без оценки узлов.
fn components(edges: &[(i64, String, String)]) -> Analysis {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut parent: Vec<usize> = Vec::new();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    let mut node = |key: String, parent: &mut Vec<usize>| -> usize {
        let next = parent.len();
        *index.entry(key).or_insert_with(|| {
            parent.push(next);
            next
        })
    };
    let mut pairs = Vec::with_capacity(edges.len());
    for (incident, kind, value) in edges {
        let a = node(format!("i:{incident}"), &mut parent);
        let b = node(format!("x:{kind}:{value}"), &mut parent);
        pairs.push((a, b));
        let (ra, rb) = (find(&mut parent, a), find(&mut parent, b));
        if ra != rb {
            parent[ra] = rb;
        }
    }
    let mut incidents: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
    let mut degree: BTreeMap<usize, BTreeMap<(String, String), i64>> = BTreeMap::new();
    for ((incident, kind, value), (a, _)) in edges.iter().zip(&pairs) {
        let root = find(&mut parent, *a);
        let list = incidents.entry(root).or_default();
        if !list.contains(incident) {
            list.push(*incident);
        }
        *degree.entry(root).or_default().entry((kind.clone(), value.clone())).or_insert(0) += 1;
    }
    let mut clusters: Vec<Cluster> = incidents
        .into_iter()
        .map(|(root, mut list)| {
            list.sort_unstable();
            let mut indicators: Vec<((String, String), i64)> = degree.remove(&root).unwrap_or_default().into_iter().collect();
            indicators.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            Cluster {
                id: list[0],
                indicators: indicators
                    .into_iter()
                    .map(|((kind, value), d)| json!({ "type": kind, "value": value, "degree": d, "betweenness": 0.0, "bridge": false }))
                    .collect(),
                incidents: list,
            }
        })
        .collect();
    clusters.sort_by(|a, b| b.incidents.len().cmp(&a.incidents.len()).then(a.id.cmp(&b.id)));
    let network_of = clusters.iter().flat_map(|c| c.incidents.iter().map(move |i| (*i, c.id))).collect();
    Analysis { source: "core", clusters, bridges: Vec::new(), network_of }
}

fn parse_analysis(v: &Value) -> Option<Analysis> {
    let mut clusters = Vec::new();
    for c in v["clusters"].as_array()? {
        clusters.push(Cluster {
            id: c["id"].as_i64()?,
            incidents: c["incidents"].as_array()?.iter().filter_map(Value::as_i64).collect(),
            indicators: c["indicators"].as_array()?.clone(),
        });
    }
    let network_of = clusters.iter().flat_map(|c| c.incidents.iter().map(move |i| (*i, c.id))).collect();
    Some(Analysis {
        source: "graph-service",
        clusters,
        bridges: v["bridges"].as_array().cloned().unwrap_or_default(),
        network_of,
    })
}

/// Разбор графа на сети. Результат хранится в памяти и пересчитывается, только
/// когда изменились индикаторы или появился/пропал Graph Engine.
async fn analysis(st: &AppState) -> Result<Arc<Analysis>, ApiError> {
    let (max_id, count): (i64, i64) = sqlx::query_as("SELECT COALESCE(MAX(id), 0), COUNT(*) FROM indicators")
        .fetch_one(&st.db)
        .await?;
    let engine = service_url(st, "graph-service").await.is_some();
    let key = format!("{max_id}:{count}:{engine}");
    let mut cache = st.analysis.lock().await;
    if let Some((k, a)) = cache.as_ref() {
        if *k == key {
            return Ok(a.clone());
        }
    }
    let edges = load_edges(&st.db).await?;
    let mut result = None;
    if engine && !edges.is_empty() {
        let body = json!({ "edges": edges_json(&edges) });
        if let Some(v) = call_service_within(st, "graph-service", "/graph/analyze", &body, Duration::from_secs(20)).await {
            result = parse_analysis(&v);
        }
    }
    // Сервис не ответил — считаем сами и не запоминаем как «с сервисом»: в следующий раз попробуем снова.
    let from_engine = result.is_some();
    let a = Arc::new(result.unwrap_or_else(|| components(&edges)));
    *cache = Some((if from_engine { key } else { format!("{max_id}:{count}:false") }, a.clone()));
    Ok(a)
}

/// Самое частое название среди инцидентов сети — её рабочее имя.
fn common_title(titles: &[&str]) -> String {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for t in titles {
        *count.entry(t.strip_prefix("Заявка: ").unwrap_or(t)).or_insert(0) += 1;
    }
    count.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0))).map(|(t, _)| t.to_string()).unwrap_or_default()
}

async fn list_networks(State(st): State<AppState>, _user: AuthUser) -> ApiResult {
    let analysis = analysis(&st).await?;
    let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, title, status FROM incidents").fetch_all(&st.db).await?;
    let info: HashMap<i64, (String, String)> = rows.into_iter().map(|(id, t, s)| (id, (t, s))).collect();
    let networks: Vec<Value> = analysis
        .clusters
        .iter()
        .filter(|c| c.incidents.len() > 1)
        .map(|c| {
            let known: Vec<&(String, String)> = c.incidents.iter().filter_map(|i| info.get(i)).collect();
            let titles: Vec<&str> = known.iter().map(|(t, _)| t.as_str()).collect();
            json!({
                "id": c.id,
                "title": common_title(&titles),
                "incidents": c.incidents.len(),
                "open": known.iter().filter(|(_, s)| s == "open").count(),
                "indicators": c.indicators.len(),
                "key": c.indicators.first(),
                "bridges": c.indicators.iter().filter(|i| i["bridge"] == true).count(),
            })
        })
        .collect();
    ok(json!({
        "success": true,
        "networks": networks,
        "bridges": analysis.bridges,
        "source": analysis.source,
        "singles": analysis.clusters.iter().filter(|c| c.incidents.len() == 1).count(),
    }))
}

async fn get_network(State(st): State<AppState>, _user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    let analysis = analysis(&st).await?;
    let cluster = analysis
        .clusters
        .iter()
        .find(|c| c.id == id && c.incidents.len() > 1)
        .ok_or_else(|| ApiError::not_found("Сеть"))?;
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(&format!(
        "SELECT id, title, status, {created} FROM incidents WHERE id = ANY($1) ORDER BY id DESC",
        created = ts("created_at")
    ))
    .bind(&cluster.incidents)
    .fetch_all(&st.db)
    .await?;
    let titles: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    let title = common_title(&titles);
    let open = rows.iter().filter(|r| r.2 == "open").count();
    let incidents: Vec<Value> = rows
        .iter()
        .map(|(id, title, status, created_at)| json!({ "id": id, "title": title, "status": status, "created_at": created_at }))
        .collect();
    // Граф только этой сети: её инциденты и их индикаторы.
    let members: HashSet<i64> = cluster.incidents.iter().copied().collect();
    let edge_rows: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT incident_id, type, value FROM indicators WHERE incident_id = ANY($1) ORDER BY id")
            .bind(&cluster.incidents)
            .fetch_all(&st.db)
            .await?;
    let mut degree: BTreeMap<String, (String, String, i64)> = BTreeMap::new();
    let mut edges = Vec::with_capacity(edge_rows.len());
    for (incident, kind, value) in edge_rows {
        let ind = format!("x:{kind}:{value}");
        degree.entry(ind.clone()).or_insert_with(|| (kind, value, 0)).2 += 1;
        edges.push(json!({ "source": format!("i:{incident}"), "target": ind }));
    }
    let mut nodes: Vec<Value> = rows
        .iter()
        .filter(|r| members.contains(&r.0))
        .map(|(id, title, status, _)| {
            json!({ "id": format!("i:{id}"), "kind": "incident", "ref": id, "label": title, "status": status, "network": cluster.id })
        })
        .collect();
    nodes.extend(degree.into_iter().map(|(id, (kind, value, d))| {
        json!({ "id": id, "kind": "indicator", "type": kind, "label": value, "degree": d })
    }));
    ok(json!({
        "success": true,
        "network": { "id": cluster.id, "title": title, "incidents": cluster.incidents.len(), "open": open },
        "incidents": incidents,
        "indicators": cluster.indicators,
        "graph": { "nodes": nodes, "edges": edges },
        "source": analysis.source,
    }))
}

#[derive(Deserialize)]
struct PathQ {
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
}

/// Кратчайшая цепочка между двумя узлами: через какие индикаторы связаны два инцидента.
async fn find_path(State(st): State<AppState>, _user: AuthUser, Query(p): Query<PathQ>) -> ApiResult {
    let edges = load_edges(&st.db).await?;
    let known = |id: &str| edges.iter().any(|(i, k, v)| format!("i:{i}") == id || format!("x:{k}:{v}") == id);
    if !known(&p.from) || !known(&p.to) {
        return Err(ApiError::not_found("Узел графа"));
    }
    let body = json!({ "edges": edges_json(&edges), "from": p.from, "to": p.to });
    let (path, source) = match call_service_within(&st, "graph-service", "/graph/path", &body, Duration::from_secs(10)).await {
        Some(v) => (
            v["path"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()),
            "graph-service",
        ),
        None => (bfs_path(&edges, &p.from, &p.to), "core"),
    };
    let Some(path) = path else {
        return ok(json!({ "success": true, "path": null, "source": source }));
    };
    let ids: Vec<i64> = path.iter().filter_map(|n| n.strip_prefix("i:")?.parse().ok()).collect();
    let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, title, status FROM incidents WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_all(&st.db)
        .await?;
    let info: HashMap<i64, (String, String)> = rows.into_iter().map(|(id, t, s)| (id, (t, s))).collect();
    let steps: Vec<Value> = path
        .iter()
        .map(|n| match n.strip_prefix("i:").and_then(|x| x.parse::<i64>().ok()) {
            Some(id) => {
                let (title, status) = info.get(&id).cloned().unwrap_or_default();
                json!({ "id": n, "kind": "incident", "ref": id, "label": title, "status": status })
            }
            None => {
                let rest = n.strip_prefix("x:").unwrap_or(n);
                let (kind, value) = rest.split_once(':').unwrap_or((rest, ""));
                json!({ "id": n, "kind": "indicator", "type": kind, "label": value })
            }
        })
        .collect();
    ok(json!({ "success": true, "path": steps, "source": source }))
}

/// Запасной поиск пути в ширину, когда Graph Engine недоступен.
fn bfs_path(edges: &[(i64, String, String)], from: &str, to: &str) -> Option<Vec<String>> {
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    for (i, k, v) in edges {
        let (a, b) = (format!("i:{i}"), format!("x:{k}:{v}"));
        adj.entry(a.clone()).or_default().push(b.clone());
        adj.entry(b).or_default().push(a);
    }
    let mut prev: HashMap<String, String> = HashMap::new();
    let mut queue = VecDeque::from([from.to_string()]);
    let mut seen: HashSet<String> = HashSet::from([from.to_string()]);
    while let Some(v) = queue.pop_front() {
        if v == to {
            let mut path = vec![v.clone()];
            let mut cur = v;
            while let Some(p) = prev.get(&cur) {
                path.push(p.clone());
                cur = p.clone();
            }
            path.reverse();
            return Some(path);
        }
        for w in adj.get(&v).into_iter().flatten() {
            if seen.insert(w.clone()) {
                prev.insert(w.clone(), v.clone());
                queue.push_back(w.clone());
            }
        }
    }
    None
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
        .route("/networks", get(list_networks))
        .route("/networks/{id}", get(get_network))
        .route("/path", get(find_path))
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
