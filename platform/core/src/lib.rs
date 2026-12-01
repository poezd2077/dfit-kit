//! Ядро Threat Intelligence Platform: веб-сервер, API /api/v1, пользователи,
//! инциденты, заявки, реестр сервисов и журнал действий.
//! База PostgreSQL принадлежит только ядру.

pub mod report;
mod report_data;
mod telegram;
pub use telegram::{telegram_loop, telegram_tick};
use telegram::*;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use std::time::Duration;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::{PgConnection, PgPool, PgPoolOptions};
use sqlx::Connection as _;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

/// Сессия «запомнить меня» (кука живёт столько же); без галочки — сутки и кука до закрытия браузера.
const SESSION_DAYS: i64 = 30;
const SHORT_SESSION_DAYS: i64 = 1;
/// Кука сессии: HttpOnly — недоступна скриптам страницы, SameSite=Strict — не уходит с чужих сайтов.
const SESSION_COOKIE: &str = "tip_session";
/// Пароль не короче стольких символов.
const MIN_PASSWORD: usize = 10;
/// Регистраций с одного адреса за LOCK_MINUTES.
const MAX_SIGNUPS_PER_ADDRESS: u32 = 5;
/// Предел тела запроса. Обычные запросы малы; запас нужен для импорта CSV.
const MAX_BODY: usize = 1024 * 1024;
const PRIORITIES: [&str; 4] = ["low", "normal", "high", "critical"];
const MAX_IMPORT_ROWS: usize = 1000;
/// Защита от подбора пароля: столько неудачных входов подряд — и вход закрыт на LOCK_MINUTES.
const MAX_FAILED_LOGINS: u32 = 5;
const MAX_FAILED_PER_ADDRESS: u32 = 20;
const LOCK_MINUTES: u64 = 15;
/// Сколько чужих индикаторов ядро отправляет в Search Service за один запрос.
const MAX_CANDIDATES: i64 = 5000;
/// Сколько связей «инцидент — индикатор» отдаём визуализатору.
const MAX_GRAPH_ROWS: i64 = 5000;
/// Сколько связей участвует в поиске сетей (Graph Engine).
const MAX_NETWORK_EDGES: i64 = 100_000;
const INDICATOR_TYPES: [&str; 7] = ["phone", "domain", "url", "email", "username", "name", "other"];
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
    /// Неудачные входы: ключ (логин или адрес) -> сколько раз и когда последний.
    failed_logins: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
    /// Ядро стоит за обратным прокси: адрес клиента берём из X-Forwarded-For.
    trust_proxy: bool,
    /// Можно ли стать администратором через регистрацию на сайте (по почте из TIP_ADMIN_EMAIL
    /// или первым пользователем). Выключено: администратора создают командой create-admin.
    admin_signup: bool,
    /// Открыта ли регистрация на сайте.
    signup_open: bool,
    /// Кука сессии только по HTTPS (за Caddy на VPS).
    cookie_secure: bool,
    /// Администратор и следователь без двухфакторного входа могут только включить его.
    require_2fa: bool,
    /// Через сколько дней удалять старые результаты OSINT и находки; 0 — не удалять.
    retention_days: i64,
    telegram: Option<Arc<Telegram>>,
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
            failed_logins: Arc::new(Mutex::new(HashMap::new())),
            trust_proxy: false,
            admin_signup: false,
            signup_open: true,
            cookie_secure: false,
            require_2fa: false,
            retention_days: 0,
            telegram: None,
        }
    }

    pub fn with_require_2fa(mut self, on: bool) -> Self {
        self.require_2fa = on;
        self
    }

    /// Пул базы — для тестов, которые готовят данные напрямую.
    #[doc(hidden)]
    pub fn db(&self) -> &PgPool {
        &self.db
    }

    pub fn with_retention_days(mut self, days: i64) -> Self {
        self.retention_days = days.max(0);
        self
    }

    /// Разрешить становиться администратором через регистрацию (демо-режим и тесты).
    pub fn with_admin_signup(mut self, on: bool) -> Self {
        self.admin_signup = on;
        self
    }

    pub fn with_signup_open(mut self, on: bool) -> Self {
        self.signup_open = on;
        self
    }

    pub fn with_cookie_secure(mut self, on: bool) -> Self {
        self.cookie_secure = on;
        self
    }

    fn session_cookie(&self, token: &str, max_age_days: Option<i64>) -> HeaderValue {
        let mut c = format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict");
        if let Some(days) = max_age_days {
            c.push_str(&format!("; Max-Age={}", days * 86400));
        }
        if self.cookie_secure {
            c.push_str("; Secure");
        }
        HeaderValue::from_str(&c).expect("кука из ASCII")
    }

    pub fn with_trusted_proxy(mut self, trust: bool) -> Self {
        self.trust_proxy = trust;
        self
    }

    /// Сколько минут ещё закрыт вход по этому ключу; None — вход открыт.
    fn locked_for(&self, key: &str, limit: u32) -> Option<u64> {
        let map = self.failed_logins.lock().unwrap();
        let (count, last) = map.get(key)?;
        let passed = last.elapsed().as_secs();
        (*count >= limit && passed < LOCK_MINUTES * 60).then(|| (LOCK_MINUTES * 60 - passed).div_ceil(60))
    }

    fn note_failed_login(&self, key: &str) {
        let mut map = self.failed_logins.lock().unwrap();
        // Старые записи выметаем, чтобы таблица не росла без конца.
        map.retain(|_, (_, last)| last.elapsed().as_secs() < LOCK_MINUTES * 60);
        let entry = map.entry(key.to_string()).or_insert((0, Instant::now()));
        entry.0 += 1;
        entry.1 = Instant::now();
    }

    fn clear_failed_logins(&self, key: &str) {
        self.failed_logins.lock().unwrap().remove(key);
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
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("Пароль: не короче {MIN_PASSWORD} символов"));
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

/// Создать администратора из консоли (на сервере): `tip-core create-admin <логин> <почта>`.
/// Это единственный способ получить роль администратора, если регистрация на сайте её не даёт.
pub async fn create_admin(db: &PgPool, username: &str, email: &str, password: &str) -> Result<String, String> {
    let username = username.trim();
    let email = email.trim().to_lowercase();
    if !(3..=32).contains(&username.chars().count()) || !username.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-') {
        return Err("Логин: 3–32 символа, буквы, цифры, _ и -".into());
    }
    if !matches!(email.split_once('@'), Some((a, b)) if !a.is_empty() && b.contains('.')) {
        return Err("Почта выглядит неверно".into());
    }
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("Пароль: не короче {MIN_PASSWORD} символов"));
    }
    let hash = hash_password(password).map_err(|_| "Не удалось посчитать хеш пароля".to_string())?;
    let mut c = db.acquire().await.map_err(|e| e.to_string())?;
    let id: i64 = match sqlx::query_scalar(
        "INSERT INTO users (username, email, password_hash, role) VALUES ($1, $2, $3, 'admin') RETURNING id",
    )
    .bind(username)
    .bind(&email)
    .bind(&hash)
    .fetch_one(&mut *c)
    .await
    {
        Ok(id) => id,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err("Логин или почта уже заняты. Пароль существующей учётной записи меняет set-password".into())
        }
        Err(e) => return Err(e.to_string()),
    };
    audit(&mut c, Some(id), "user.create_admin", username).await;
    Ok(username.to_string())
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

/// Запись в ленту инцидента.
async fn event(c: &mut PgConnection, incident_id: i64, user_id: Option<i64>, kind: &str, body: &str) -> Result<(), ApiError> {
    sqlx::query("INSERT INTO incident_events (incident_id, user_id, kind, body) VALUES ($1, $2, $3, $4)")
        .bind(incident_id)
        .bind(user_id)
        .bind(kind)
        .bind(body)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Уведомление пользователю. Самому себе о своих же действиях не шлём.
async fn notify(c: &mut PgConnection, to: Option<i64>, actor: i64, text: &str, incident_id: Option<i64>) -> Result<(), ApiError> {
    let Some(to) = to.filter(|u| *u != actor) else { return Ok(()) };
    sqlx::query("INSERT INTO notifications (user_id, text, incident_id) VALUES ($1, $2, $3)")
        .bind(to)
        .bind(text)
        .bind(incident_id)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Теги: без пробелов по краям, в нижнем регистре, без повторов, не длиннее 30 символов.
fn clean_tags(tags: &[String]) -> Result<Vec<String>, ApiError> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t = t.trim().trim_start_matches('#').to_lowercase();
        if t.is_empty() {
            continue;
        }
        if t.chars().count() > 30 {
            return Err(ApiError::bad("Тег: не длиннее 30 символов"));
        }
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if out.len() > 10 {
        return Err(ApiError::bad("Не больше 10 тегов"));
    }
    Ok(out)
}

fn valid_date(d: &str) -> bool {
    let p: Vec<&str> = d.split('-').collect();
    p.len() == 3
        && p[0].len() == 4
        && p.iter().all(|x| x.chars().all(|c| c.is_ascii_digit()))
        && matches!(p[1].parse::<u32>(), Ok(1..=12))
        && matches!(p[2].parse::<u32>(), Ok(1..=31))
}

/// Поле запроса, которое можно не прислать, прислать значение или прислать null (очистить).
fn nullable<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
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
            let host = host.rsplit_once('@').map_or(host, |(_, h)| h); // user:pass@host
            let host = host.split(':').next().unwrap_or(""); // порт
            let host = host.strip_prefix("www.").unwrap_or(host);
            // Только буквы (в том числе не латинские — домены-подделки), цифры, «-» и «.»; части не пустые
            // и не начинаются с «-». Иначе значение вроде «--output=x.y» ушло бы во внешние программы как параметр.
            let ok = host.contains('.')
                && host.len() <= 253
                && host.split('.').all(|l| !l.is_empty() && !l.starts_with('-') && l.chars().all(|c| c.is_alphanumeric() || c == '-'));
            if !ok {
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
        "username" => {
            // Ник в мессенджере или соцсети: без «@», в нижнем регистре — сайты не различают регистр.
            let nick = v.trim_start_matches('@').to_lowercase();
            let ok = (2..=64).contains(&nick.len())
                && nick.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                && nick.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
            if !ok {
                return Err(format!("Ник «{v}»: латиница, цифры, «_», «.», «-», от 2 до 64 символов"));
            }
            Ok(nick)
        }
        "name" => {
            // ФИО: слова с заглавной буквы через один пробел — «иванов  иван» и «Иванов Иван» одно и то же.
            let words: Vec<String> = v
                .split_whitespace()
                .map(|w| {
                    let mut out = String::new();
                    let mut start = true;
                    for c in w.chars() {
                        if start { out.extend(c.to_uppercase()); } else { out.extend(c.to_lowercase()); }
                        start = c == '-' || c == '\'';
                    }
                    out
                })
                .collect();
            let joined = words.join(" ");
            let ok = words.len() >= 2
                && joined.chars().count() <= 100
                && joined.chars().all(|c| c.is_alphabetic() || " -'.".contains(c));
            if !ok {
                return Err(format!("ФИО «{v}»: хотя бы фамилия и имя, только буквы, пробел, «-», «'», «.»"));
            }
            Ok(joined)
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

/// Значение куки сессии из заголовка Cookie.
fn session_cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == SESSION_COOKIE)
        .map(|(_, v)| v.to_string())
        .filter(|v| v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()))
}

pub struct AuthUser {
    id: i64,
    username: String,
    email: Option<String>,
    role: String,
    token_hash: String,
    totp_enabled: bool,
    /// Обязателен двухфакторный вход, а он не включён: доступны только профиль и включение 2FA.
    must_enroll_2fa: bool,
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
        json!({
            "id": self.id, "username": self.username, "email": self.email, "role": self.role,
            "totp_enabled": self.totp_enabled, "must_enroll_2fa": self.must_enroll_2fa,
        })
    }
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_string);
        let token = match bearer {
            Some(t) => t,
            None => {
                let t = session_cookie_value(&parts.headers).ok_or_else(ApiError::unauthorized)?;
                // Кука уходит с запросом сама, поэтому изменяющие запросы с ней должны нести
                // заголовок, который чужой сайт без разрешения CORS поставить не может (защита от CSRF).
                let safe = matches!(parts.method.as_str(), "GET" | "HEAD" | "OPTIONS");
                let marked = parts.headers.get("x-requested-with").and_then(|v| v.to_str().ok()) == Some("tip");
                if !safe && !marked {
                    return Err(ApiError::new(StatusCode::FORBIDDEN, "csrf", "Запрос без заголовка X-Requested-With: tip отклонён"));
                }
                t
            }
        };
        let token = token.as_str();
        let token_hash = sha256_hex(token);
        let row: Option<(i64, String, String, Option<String>, bool)> = sqlx::query_as(&format!(
            "SELECT u.id, u.username, u.role, u.email, u.totp_enabled FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = $1 AND s.expires_at > {NOW_EPOCH}"
        ))
        .bind(&token_hash)
        .fetch_optional(&state.db)
        .await?;
        let (id, username, role, email, totp_enabled) = row.ok_or_else(ApiError::unauthorized)?;
        let must_enroll_2fa = state.require_2fa && (role == "admin" || role == "investigator") && !totp_enabled;
        if must_enroll_2fa {
            // Пока не включён двухфакторный вход — только профиль, смена пароля, включение 2FA и выход.
            let path = parts.uri.path();
            let path = path.strip_prefix("/api/v1").unwrap_or(path);
            const ALLOWED: [&str; 6] = ["/me", "/me/password", "/me/totp/setup", "/me/totp/enable", "/auth/logout", "/me/sessions"];
            if !ALLOWED.contains(&path) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "totp_setup_required",
                    "Для этой роли обязателен двухфакторный вход: включите его в профиле",
                ));
            }
        }
        // Время последнего запроса для списка сессий — не чаще раза в 5 минут, чтобы не писать в базу на каждый запрос.
        let _ = sqlx::query("UPDATE sessions SET last_seen = now() WHERE token_hash = $1 AND last_seen < now() - interval '5 minutes'")
            .bind(&token_hash)
            .execute(&state.db)
            .await;
        Ok(AuthUser { id, username, email, role, token_hash, totp_enabled, must_enroll_2fa })
    }
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
    /// Шестизначный код из приложения, если включён двухфакторный вход.
    #[serde(default)]
    code: String,
    /// «Запомнить меня»: кука на SESSION_DAYS дней, иначе — до закрытия браузера.
    #[serde(default = "yes")]
    remember: bool,
}

fn yes() -> bool {
    true
}

/// Адрес клиента: за прокси — из X-Forwarded-For, иначе адрес соединения.
fn client_address(st: &AppState, parts: &Parts) -> Option<String> {
    if st.trust_proxy {
        if let Some(v) = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = v.split(',').next().map(str::trim).filter(|x| !x.is_empty()) {
                return Some(first.to_string());
            }
        }
    }
    parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string())
}

fn too_many(minutes: u64) -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too_many_attempts",
        format!("Слишком много неудачных попыток входа. Попробуйте через {minutes} мин."),
    )
}

fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
        .unwrap_or(false)
}

// ---------- двухфакторный вход (TOTP, RFC 6238) ----------

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(BASE32[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.chars().filter(|c| *c != '=' && !c.is_whitespace()) {
        let v = BASE32.iter().position(|x| *x as char == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push(((buffer >> (bits - 8)) & 255) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// Код для шага времени (30 секунд на шаг).
pub fn totp_code(secret_base32: &str, step: u64) -> Option<String> {
    use hmac::{Hmac, Mac};
    let key = base32_decode(secret_base32)?;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&key).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 15) as usize;
    let number = u32::from_be_bytes([digest[offset] & 127, digest[offset + 1], digest[offset + 2], digest[offset + 3]]);
    Some(format!("{:06}", number % 1_000_000))
}

pub fn totp_step_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 30).unwrap_or(0)
}

/// Подходит ли код: текущий шаг и по одному соседнему (часы телефона могут отставать).
/// Возвращает шаг, на котором код подошёл, если он новее последнего использованного.
fn totp_matches(secret: &str, code: &str, last_step: i64) -> Option<i64> {
    let code = code.trim().replace(' ', "");
    let now = totp_step_now();
    [now.saturating_sub(1), now, now + 1]
        .into_iter()
        .find(|step| (*step as i64) > last_step && totp_code(secret, *step).as_deref() == Some(code.as_str()))
        .map(|s| s as i64)
}

#[derive(Deserialize)]
struct RegisterIn {
    username: String,
    email: String,
    password: String,
}

async fn register(State(st): State<AppState>, parts: Parts, ApiJson(c): ApiJson<RegisterIn>) -> ApiResult {
    if !st.signup_open {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "signup_closed", "Регистрация закрыта. Учётную запись выдаёт администратор."));
    }
    // Не больше MAX_SIGNUPS_PER_ADDRESS регистраций с одного адреса за LOCK_MINUTES.
    let signup_key = client_address(&st, &parts).map(|a| format!("signup:{a}"));
    if let Some(minutes) = signup_key.as_deref().and_then(|k| st.locked_for(k, MAX_SIGNUPS_PER_ADDRESS)) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts", format!("Слишком много регистраций. Попробуйте через {minutes} мин.")));
    }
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
    if c.password.chars().count() < MIN_PASSWORD {
        return Err(ApiError::bad(format!("Пароль: не короче {MIN_PASSWORD} символов")));
    }
    let hash = hash_password(&c.password)?;

    let mut db = st.db.acquire().await?;
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&mut *db).await?;
    // Почта при регистрации не подтверждается, поэтому роль администратора через сайт
    // даётся только в демо-режиме и тестах (admin_signup). На сервере — команда create-admin.
    let is_admin = st.admin_signup
        && match st.admin_email.as_deref() {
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
    if let Some(k) = &signup_key {
        st.note_failed_login(k);
    }
    audit(&mut db, Some(id), "user.register", &username).await;
    created(json!({ "success": true, "user": { "id": id, "username": username, "email": email, "role": role } }))
}

async fn login(State(st): State<AppState>, parts: Parts, ApiJson(c): ApiJson<Credentials>) -> ApiResult {
    let wrong = || ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Неверный логин или пароль");
    let login_key = format!("login:{}", c.username.trim().to_lowercase());
    let address_key = client_address(&st, &parts).map(|a| format!("addr:{a}"));
    if let Some(minutes) = st.locked_for(&login_key, MAX_FAILED_LOGINS) {
        return Err(too_many(minutes));
    }
    if let Some(minutes) = address_key.as_deref().and_then(|k| st.locked_for(k, MAX_FAILED_PER_ADDRESS)) {
        return Err(too_many(minutes));
    }
    let fail = |st: &AppState| {
        st.note_failed_login(&login_key);
        if let Some(k) = &address_key {
            st.note_failed_login(k);
        }
    };

    let mut db = st.db.acquire().await?;
    let row: Option<(i64, String, String, String, bool, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, username, role, password_hash, totp_enabled, totp_secret, totp_last_step
         FROM users WHERE username = $1 OR email = lower($1)",
    )
    .bind(c.username.trim())
    .fetch_optional(&mut *db)
    .await?;
    let Some((id, username, role, hash, totp_enabled, totp_secret, last_step)) = row else {
        fail(&st);
        audit(&mut db, None, "login.failed", c.username.trim()).await;
        return Err(wrong());
    };
    if !verify_password(&c.password, &hash) {
        fail(&st);
        audit(&mut db, Some(id), "login.failed", &username).await;
        return Err(wrong());
    }
    if totp_enabled {
        if c.code.trim().is_empty() {
            // Пароль верный, но нужен второй шаг: это не неудачная попытка.
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "totp_required", "Введите код из приложения"));
        }
        let step = totp_secret.as_deref().and_then(|secret| totp_matches(secret, &c.code, last_step));
        let Some(step) = step else {
            fail(&st);
            audit(&mut db, Some(id), "login.failed", &format!("{username}: неверный код")).await;
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "totp_invalid", "Неверный код из приложения"));
        };
        // Один код — один вход: повторно тот же код не примем.
        sqlx::query("UPDATE users SET totp_last_step = $1 WHERE id = $2").bind(step).bind(id).execute(&mut *db).await?;
    }
    st.clear_failed_logins(&login_key);

    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    sqlx::query(&format!("DELETE FROM sessions WHERE expires_at <= {NOW_EPOCH}"))
        .execute(&mut *db)
        .await?;
    let agent: String = parts
        .headers
        .get(header::USER_AGENT)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).chars().filter(|c| !c.is_control()).take(300).collect())
        .unwrap_or_default();
    let address = client_address(&st, &parts).unwrap_or_default();
    sqlx::query(&format!(
        "INSERT INTO sessions (token_hash, user_id, expires_at, user_agent, address) VALUES ($1, $2, {NOW_EPOCH} + $3, $4, $5)"
    ))
    .bind(sha256_hex(&token))
    .bind(id)
    .bind(if c.remember { SESSION_DAYS } else { SHORT_SESSION_DAYS } * 86400)
    .bind(&agent)
    .bind(&address)
    .execute(&mut *db)
    .await?;
    audit(&mut db, Some(id), "login.ok", &username).await;
    // Браузеру — кука HttpOnly; токен в ответе остаётся для программ, которые ходят в API с Bearer.
    let mut resp = Json(json!({
        "success": true,
        "token": token,
        "user": { "id": id, "username": username, "role": role }
    }))
    .into_response();
    resp.headers_mut().insert(header::SET_COOKIE, st.session_cookie(&token, c.remember.then_some(SESSION_DAYS)));
    Ok(resp)
}

#[derive(Deserialize)]
struct PasswordChange {
    current: String,
    new: String,
}

/// Смена своего пароля. Остальные сессии закрываются, текущая остаётся.
async fn change_password(State(st): State<AppState>, user: AuthUser, ApiJson(p): ApiJson<PasswordChange>) -> ApiResult {
    if p.new.chars().count() < MIN_PASSWORD {
        return Err(ApiError::bad(format!("Пароль: не короче {MIN_PASSWORD} символов")));
    }
    let mut db = st.db.acquire().await?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1").bind(user.id).fetch_one(&mut *db).await?;
    if !verify_password(&p.current, &hash) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "Текущий пароль неверен"));
    }
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2").bind(hash_password(&p.new)?).bind(user.id).execute(&mut *db).await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(user.id)
        .bind(&user.token_hash)
        .execute(&mut *db)
        .await?;
    audit(&mut db, Some(user.id), "user.password_change", &user.username).await;
    ok(json!({ "success": true }))
}

#[derive(Deserialize)]
struct PasswordSet {
    password: String,
}

/// Администратор задаёт пользователю новый пароль (например, если тот его забыл).
/// Двухфакторный вход при этом сбрасывается: иначе потерявший телефон не войдёт.
async fn admin_set_password(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(p): ApiJson<PasswordSet>,
) -> ApiResult {
    user.require_admin()?;
    if p.password.chars().count() < MIN_PASSWORD {
        return Err(ApiError::bad(format!("Пароль: не короче {MIN_PASSWORD} символов")));
    }
    let mut db = st.db.acquire().await?;
    let name: Option<String> = sqlx::query_scalar("SELECT username FROM users WHERE id = $1").bind(id).fetch_optional(&mut *db).await?;
    let name = name.ok_or_else(|| ApiError::not_found("Пользователь"))?;
    sqlx::query("UPDATE users SET password_hash = $1, totp_enabled = false, totp_secret = NULL WHERE id = $2")
        .bind(hash_password(&p.password)?)
        .bind(id)
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(id)
        .bind(&user.token_hash)
        .execute(&mut *db)
        .await?;
    st.clear_failed_logins(&format!("login:{}", name.to_lowercase()));
    audit(&mut db, Some(user.id), "user.password_reset", &name).await;
    ok(json!({ "success": true }))
}

/// Первый шаг включения двухфакторного входа: выдаём секрет для приложения.
async fn totp_setup(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    if user.totp_enabled {
        return Err(ApiError::bad("Двухфакторный вход уже включён"));
    }
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    let secret = base32_encode(&bytes);
    sqlx::query("UPDATE users SET totp_secret = $1 WHERE id = $2").bind(&secret).bind(user.id).execute(&st.db).await?;
    let uri = format!("otpauth://totp/TIP:{}?secret={secret}&issuer=TIP&digits=6&period=30", user.username);
    ok(json!({ "success": true, "secret": secret, "uri": uri }))
}

#[derive(Deserialize)]
struct CodeIn {
    code: String,
}

/// Второй шаг: пользователь доказывает, что приложение настроено, введя код.
async fn totp_enable(State(st): State<AppState>, user: AuthUser, ApiJson(c): ApiJson<CodeIn>) -> ApiResult {
    let mut db = st.db.acquire().await?;
    let secret: Option<String> = sqlx::query_scalar("SELECT totp_secret FROM users WHERE id = $1").bind(user.id).fetch_one(&mut *db).await?;
    let secret = secret.ok_or_else(|| ApiError::bad("Сначала получите секрет"))?;
    let step = totp_matches(&secret, &c.code, 0).ok_or_else(|| ApiError::bad("Код не подошёл. Проверьте время на телефоне."))?;
    sqlx::query("UPDATE users SET totp_enabled = true, totp_last_step = $1 WHERE id = $2").bind(step).bind(user.id).execute(&mut *db).await?;
    audit(&mut db, Some(user.id), "user.totp_on", &user.username).await;
    ok(json!({ "success": true }))
}

#[derive(Deserialize)]
struct PasswordOnly {
    password: String,
}

async fn totp_disable(State(st): State<AppState>, user: AuthUser, ApiJson(p): ApiJson<PasswordOnly>) -> ApiResult {
    let mut db = st.db.acquire().await?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1").bind(user.id).fetch_one(&mut *db).await?;
    if !verify_password(&p.password, &hash) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "Пароль неверен"));
    }
    sqlx::query("UPDATE users SET totp_enabled = false, totp_secret = NULL WHERE id = $1").bind(user.id).execute(&mut *db).await?;
    audit(&mut db, Some(user.id), "user.totp_off", &user.username).await;
    ok(json!({ "success": true }))
}

async fn logout(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let mut db = st.db.acquire().await?;
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
        .bind(&user.token_hash)
        .execute(&mut *db)
        .await?;
    audit(&mut db, Some(user.id), "logout", &user.username).await;
    let mut resp = Json(json!({ "success": true })).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, st.session_cookie("deleted", Some(0)));
    Ok(resp)
}

/// Какая версия платформы запущена (коммит из репозитория) — для администратора.
async fn version(user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let v = std::env::var("TIP_VERSION").ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| "dev".into());
    ok(json!({ "success": true, "version": v }))
}

/// Мои сессии: где и когда я вошёл. Номер сессии — начало отпечатка токена (сам токен не раскрывается).
async fn my_sessions(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let rows: Vec<(String, String, String, String, String, i64)> = sqlx::query_as(&format!(
        "SELECT token_hash, {created}, {seen}, user_agent, address, expires_at FROM sessions
         WHERE user_id = $1 AND expires_at > {NOW_EPOCH} ORDER BY last_seen DESC",
        created = ts("created_at"),
        seen = ts("last_seen")
    ))
    .bind(user.id)
    .fetch_all(&st.db)
    .await?;
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(hash, created, seen, agent, address, expires)| {
            json!({ "id": &hash[..16], "current": hash == user.token_hash, "created_at": created, "last_seen": seen,
                    "user_agent": agent, "address": address, "expires_at": expires })
        })
        .collect();
    ok(json!({ "success": true, "sessions": list }))
}

/// Закрыть одну свою сессию (например, на потерянном телефоне).
async fn close_session(State(st): State<AppState>, user: AuthUser, Path(id): Path<String>) -> ApiResult {
    if id.len() != 16 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad("Неверный номер сессии"));
    }
    if user.token_hash.starts_with(&id) {
        return Err(ApiError::bad("Это текущая сессия — для неё есть «Выйти»"));
    }
    let mut db = st.db.acquire().await?;
    let n = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND left(token_hash, 16) = $2")
        .bind(user.id)
        .bind(&id)
        .execute(&mut *db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("Сессия"));
    }
    audit(&mut db, Some(user.id), "session.close", &user.username).await;
    ok(json!({ "success": true }))
}

/// Выйти на всех устройствах, кроме этого.
async fn close_other_sessions(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let mut db = st.db.acquire().await?;
    let n = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2")
        .bind(user.id)
        .bind(&user.token_hash)
        .execute(&mut *db)
        .await?
        .rows_affected();
    audit(&mut db, Some(user.id), "session.close_others", &format!("{}: закрыто {n}", user.username)).await;
    ok(json!({ "success": true, "closed": n }))
}

/// Срок хранения: удаляем старые результаты проверок и находки. Журнал действий и инциденты не трогаем.
/// Возвращает (сведений OSINT, проверок ников, находок).
pub async fn retention_tick(st: &AppState) -> Result<(u64, u64, u64), ApiError> {
    if st.retention_days <= 0 {
        return Ok((0, 0, 0));
    }
    let days = st.retention_days as i32;
    let osint = sqlx::query(
        "DELETE FROM indicator_osint
         WHERE GREATEST(COALESCE(offline_at, '-infinity'), COALESCE(mentions_at, '-infinity')) < now() - make_interval(days => $1)",
    )
    .bind(days)
    .execute(&st.db)
    .await?
    .rows_affected();
    let nicks = sqlx::query("DELETE FROM username_osint WHERE checked_at < now() - make_interval(days => $1)")
        .bind(days)
        .execute(&st.db)
        .await?
        .rows_affected();
    // Отклонённые — по дате решения; непросмотренные — если их давно никто не видел в источниках.
    let findings = sqlx::query(
        "DELETE FROM findings WHERE (status = 'rejected' AND reviewed_at < now() - make_interval(days => $1))
            OR (status = 'new' AND last_seen < now() - make_interval(days => $1))",
    )
    .bind(days)
    .execute(&st.db)
    .await?
    .rows_affected();
    if osint + nicks + findings > 0 {
        let mut db = st.db.acquire().await?;
        audit(&mut db, None, "retention", &format!(
            "старше {days} дн. удалено: сведений OSINT {osint}, проверок ников {nicks}, находок {findings}"
        ))
        .await;
    }
    Ok((osint, nicks, findings))
}

/// Срок хранения проверяется раз в сутки (первый раз — через минуту после запуска).
pub async fn retention_loop(st: AppState) {
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        if let Err(e) = retention_tick(&st).await {
            eprintln!("[retention] {}", e.message);
        }
        tokio::time::sleep(Duration::from_secs(86_400)).await;
    }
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
    type Row = (i64, String, String, String, String, i64, i64, String, Option<String>, Option<String>, Vec<String>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT i.id, i.title, i.status, {created}, u.username,
                (SELECT COUNT(*) FROM indicators x WHERE x.incident_id = i.id),
                (SELECT COUNT(DISTINCT b.incident_id) FROM indicators a
                   JOIN indicators b ON b.type = a.type AND b.value = a.value
                                    AND b.incident_id <> a.incident_id
                  WHERE a.incident_id = i.id),
                i.priority, au.username, to_char(i.due_date, 'YYYY-MM-DD'), i.tags, i.merged_into
         FROM incidents i JOIN users u ON u.id = i.created_by
         LEFT JOIN users au ON au.id = i.assignee_id
         ORDER BY i.id DESC",
        created = ts("i.created_at")
    ))
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, status, created_at, created_by, indicators, matches, priority, assignee, due_date, tags, merged_into)| {
            json!({
                "id": id, "title": title, "status": status, "created_at": created_at,
                "created_by": created_by, "indicator_count": indicators, "match_count": matches,
                "priority": priority, "assignee": assignee, "due_date": due_date, "tags": tags,
                "merged_into": merged_into,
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
    event(&mut tx, id, Some(user.id), "created", "").await?;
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

type IncidentRow = (
    i64, String, String, String, String, String, Option<i64>,
    String, Option<i64>, Option<String>, Option<String>, Vec<String>, Option<i64>,
);

/// Карточка инцидента и его лента (события и комментарии по порядку).
async fn load_incident(db: &PgPool, id: i64) -> Result<(Value, Vec<Value>), ApiError> {
    let row: Option<IncidentRow> = sqlx::query_as(&format!(
        "SELECT i.id, i.title, i.description, i.status, {created}, u.username, i.request_id,
                i.priority, i.assignee_id, au.username, to_char(i.due_date, 'YYYY-MM-DD'), i.tags, i.merged_into
         FROM incidents i JOIN users u ON u.id = i.created_by
         LEFT JOIN users au ON au.id = i.assignee_id WHERE i.id = $1",
        created = ts("i.created_at")
    ))
    .bind(id)
    .fetch_optional(db)
    .await?;
    let (iid, title, description, status, created_at, created_by, request_id, priority, assignee_id, assignee, due_date, tags, merged_into) =
        row.ok_or_else(|| ApiError::not_found("Инцидент"))?;
    let incident = json!({
        "id": iid, "title": title, "description": description, "status": status,
        "created_at": created_at, "created_by": created_by, "request_id": request_id,
        "priority": priority,
        "assignee": assignee.map(|name| json!({ "id": assignee_id, "username": name })),
        "due_date": due_date, "tags": tags, "merged_into": merged_into,
    });
    let rows: Vec<(i64, String, String, String, Option<String>)> = sqlx::query_as(&format!(
        "SELECT e.id, e.kind, e.body, {created}, u.username
         FROM incident_events e LEFT JOIN users u ON u.id = e.user_id
         WHERE e.incident_id = $1 ORDER BY e.id",
        created = ts("e.created_at")
    ))
    .bind(id)
    .fetch_all(db)
    .await?;
    let timeline = rows
        .into_iter()
        .map(|(id, kind, body, created_at, user)| {
            json!({ "id": id, "kind": kind, "body": body, "created_at": created_at, "user": user })
        })
        .collect();
    Ok((incident, timeline))
}

async fn get_incident(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    let mut view = incident_view(&st, id).await?;
    if !user.is_staff() {
        redact_for_public(&mut view);
    }
    ok(view)
}

/// Скрывает часть значения индикатора: видно, что это за признак, но не сам номер или адрес.
pub fn mask(kind: &str, value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let keep = |head: usize, tail: usize| -> String {
        if chars.len() <= head + tail {
            return "•••".to_string();
        }
        let start: String = chars[..head].iter().collect();
        let end: String = chars[chars.len() - tail..].iter().collect();
        format!("{start}•••{end}")
    };
    match kind {
        "phone" => keep(5, 2),
        // ФИО обычный пользователь видит только по первым буквам: «И••• И•••».
        "name" => value.split_whitespace().map(|w| format!("{}•••", w.chars().next().unwrap_or('•'))).collect::<Vec<_>>().join(" "),
        "email" => match value.split_once('@') {
            Some((name, domain)) => {
                let zone = domain.rsplit('.').next().unwrap_or("");
                format!("{}•••@•••.{zone}", name.chars().next().unwrap_or('•'))
            }
            None => "•••".to_string(),
        },
        "domain" => {
            let zone = value.rsplit('.').next().unwrap_or("");
            format!("{}•••.{zone}", chars.iter().take(2).collect::<String>())
        }
        "url" => {
            let scheme = if value.starts_with("http://") { "http" } else { "https" };
            format!("{scheme}://•••")
        }
        _ => keep(2, 0),
    }
}

/// Вид карточки для обычного пользователя: без описания, ленты, отпечатков и
/// подробностей связей; значения индикаторов скрыты частично.
fn redact_for_public(view: &mut Value) {
    view["restricted"] = json!(true);
    view["incident"]["description"] = json!("");
    if let Some(list) = view["indicators"].as_array_mut() {
        for i in list {
            let masked = mask(i["type"].as_str().unwrap_or(""), i["value"].as_str().unwrap_or(""));
            i["value"] = json!(masked);
            // Отпечаток тоже прячем: по нему номер телефона подбирается перебором.
            i["sha256"] = json!("");
        }
    }
    let count = view["matches"].as_array().map_or(0, Vec::len);
    view["match_count"] = json!(count);
    view["matches"] = json!([]);
    view["timeline"] = json!([]);
    if view["threat"].is_object() {
        view["threat"]["reasons"] = json!([]);
    }
}

/// Всё об инциденте: карточка, индикаторы, возможные связи, сеть, лента.
async fn incident_view(st: &AppState, id: i64) -> Result<Value, ApiError> {
    let (incident, timeline) = load_incident(&st.db, id).await?;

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
        if let Some(v) = call_service(st, "search-service", "/search/matches", &body).await {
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
    let analysis = analysis(st).await?;
    let network = analysis.network_of.get(&id).and_then(|net| {
        let size = analysis.clusters.iter().find(|c| c.id == *net)?.incidents.len();
        (size > 1).then(|| json!({ "id": net, "incidents": size }))
    });

    // Оценка угрозы по правилам (Analyzer Service). Сервиса нет — оценки нет.
    let hosts: Vec<String> = indicators.iter().filter_map(|i| host_of(i["type"].as_str()?, i["value"].as_str()?)).collect();
    let known = load_enrichments(&st.db, &hosts).await?;
    let case = json!({
        "title": incident["title"],
        "description": incident["description"],
        "indicators": indicators.iter().map(|i| json!({ "type": i["type"], "value": i["value"] })).collect::<Vec<_>>(),
        "matches": matches.iter().map(|m| json!({ "confidence": m["confidence"] })).collect::<Vec<_>>(),
        "network_size": network.as_ref().map(|n| n["incidents"].clone()),
        "enrichments": known,
    });
    let threat = call_service(st, "analyzer-service", "/threat/score", &case)
        .await
        .map(|v| json!({ "score": v["score"], "level": v["level"], "reasons": v["reasons"] }));
    Ok(json!({
        "success": true,
        "incident": incident,
        "indicators": indicators,
        "matches": matches,
        "matches_source": source,
        "network": network,
        "timeline": timeline,
        "threat": threat,
    }))
}

#[derive(Deserialize)]
struct IncidentPatch {
    title: Option<String>,
    description: Option<String>,
    status: Option<String>,
    priority: Option<String>,
    tags: Option<Vec<String>>,
    /// null снимает назначение.
    #[serde(default, deserialize_with = "nullable")]
    assignee_id: Option<Option<i64>>,
    /// «2026-12-31» или null, чтобы убрать срок.
    #[serde(default, deserialize_with = "nullable")]
    due_date: Option<Option<String>>,
}

/// Правка инцидента: название, описание, статус, приоритет, теги, следователь, срок —
/// любое сочетание. Каждое изменение попадает в ленту инцидента.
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
    if let Some(pr) = p.priority.as_deref() {
        if !PRIORITIES.contains(&pr) {
            return Err(ApiError::bad(format!("Приоритет: {}", PRIORITIES.join(", "))));
        }
    }
    if let Some(Some(d)) = &p.due_date {
        if !valid_date(d) {
            return Err(ApiError::bad("Срок: дата в виде ГГГГ-ММ-ДД"));
        }
    }
    let tags = p.tags.as_deref().map(clean_tags).transpose()?;

    let mut tx = st.db.begin().await?;
    incident_exists(&mut tx, id).await?;
    let mut changed = Vec::new();
    if let Some(t) = title {
        sqlx::query("UPDATE incidents SET title = $1 WHERE id = $2").bind(t).bind(id).execute(&mut *tx).await?;
        event(&mut tx, id, Some(user.id), "title", t).await?;
        changed.push("название".to_string());
    }
    if let Some(d) = p.description.as_deref() {
        sqlx::query("UPDATE incidents SET description = $1 WHERE id = $2")
            .bind(d.trim())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        event(&mut tx, id, Some(user.id), "description", "").await?;
        changed.push("описание".to_string());
    }
    if let Some(s) = p.status.as_deref() {
        let n = sqlx::query("UPDATE incidents SET status = $1 WHERE id = $2 AND status <> $1")
            .bind(s)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n > 0 {
            event(&mut tx, id, Some(user.id), "status", s).await?;
            changed.push(format!("статус -> {s}"));
        }
    }
    if let Some(pr) = p.priority.as_deref() {
        let n = sqlx::query("UPDATE incidents SET priority = $1 WHERE id = $2 AND priority <> $1")
            .bind(pr)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n > 0 {
            event(&mut tx, id, Some(user.id), "priority", pr).await?;
            changed.push(format!("приоритет -> {pr}"));
        }
    }
    if let Some(tags) = &tags {
        sqlx::query("UPDATE incidents SET tags = $1 WHERE id = $2").bind(tags).bind(id).execute(&mut *tx).await?;
        event(&mut tx, id, Some(user.id), "tags", &tags.join(", ")).await?;
        changed.push("теги".to_string());
    }
    if let Some(due) = &p.due_date {
        sqlx::query("UPDATE incidents SET due_date = $1::date WHERE id = $2")
            .bind(due.as_deref())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        event(&mut tx, id, Some(user.id), "due_date", due.as_deref().unwrap_or("")).await?;
        changed.push("срок".to_string());
    }
    if let Some(assignee) = p.assignee_id {
        let name: Option<String> = match assignee {
            Some(uid) => {
                // Вести инцидент может только следователь или администратор.
                let found: Option<String> = sqlx::query_scalar(
                    "SELECT username FROM users WHERE id = $1 AND role IN ('admin', 'investigator')",
                )
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?;
                Some(found.ok_or_else(|| ApiError::bad("Назначить можно только следователя или администратора"))?)
            }
            None => None,
        };
        sqlx::query("UPDATE incidents SET assignee_id = $1 WHERE id = $2").bind(assignee).bind(id).execute(&mut *tx).await?;
        event(&mut tx, id, Some(user.id), "assignee", name.as_deref().unwrap_or("")).await?;
        notify(&mut tx, assignee, user.id, &format!("Вам назначен инцидент #{id}"), Some(id)).await?;
        changed.push(format!("следователь -> {}", name.as_deref().unwrap_or("никто")));
    }
    if !changed.is_empty() {
        audit(&mut tx, Some(user.id), "incident.update", &format!("#{id}: {}", changed.join(", "))).await;
    }
    tx.commit().await?;
    ok(json!({ "success": true }))
}

#[derive(Deserialize)]
struct CommentIn {
    body: String,
}

async fn add_comment(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(c): ApiJson<CommentIn>,
) -> ApiResult {
    user.require_staff()?;
    let body = c.body.trim();
    if body.is_empty() || body.chars().count() > 5000 {
        return Err(ApiError::bad("Комментарий: от 1 до 5000 символов"));
    }
    let mut tx = st.db.begin().await?;
    let row: Option<(Option<i64>, i64)> = sqlx::query_as("SELECT assignee_id, created_by FROM incidents WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let (assignee, creator) = row.ok_or_else(|| ApiError::not_found("Инцидент"))?;
    event(&mut tx, id, Some(user.id), "comment", body).await?;
    // О комментарии узнаёт тот, кто ведёт инцидент; если никто не ведёт — тот, кто его завёл.
    let text = format!("{} оставил комментарий к инциденту #{id}", user.username);
    notify(&mut tx, assignee.or(Some(creator)), user.id, &text, Some(id)).await?;
    tx.commit().await?;
    created(json!({ "success": true }))
}

#[derive(Deserialize)]
struct MergeIn {
    into: i64,
}

/// Объединение дублей: индикаторы переезжают в основной инцидент, а этот
/// закрывается с пометкой, куда он влит.
async fn merge_incident(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(m): ApiJson<MergeIn>,
) -> ApiResult {
    user.require_staff()?;
    if m.into == id {
        return Err(ApiError::bad("Нельзя объединить инцидент с самим собой"));
    }
    let mut tx = st.db.begin().await?;
    incident_exists(&mut tx, id).await?;
    let target: Option<Option<i64>> = sqlx::query_scalar("SELECT merged_into FROM incidents WHERE id = $1")
        .bind(m.into)
        .fetch_optional(&mut *tx)
        .await?;
    match target {
        None => return Err(ApiError::not_found("Основной инцидент")),
        Some(Some(_)) => return Err(ApiError::bad("Основной инцидент сам влит в другой")),
        Some(None) => {}
    }
    let already: Option<i64> = sqlx::query_scalar("SELECT merged_into FROM incidents WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if already.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "conflict", "Инцидент уже объединён с другим"));
    }
    let moved = sqlx::query(
        "INSERT INTO indicators (incident_id, type, value, hash)
         SELECT $1, type, value, hash FROM indicators WHERE incident_id = $2
         ON CONFLICT (incident_id, type, value) DO NOTHING",
    )
    .bind(m.into)
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query("DELETE FROM indicators WHERE incident_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("UPDATE incidents SET status = 'closed', merged_into = $1 WHERE id = $2")
        .bind(m.into)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    event(&mut tx, id, Some(user.id), "merged_into", &m.into.to_string()).await?;
    event(&mut tx, m.into, Some(user.id), "merged_from", &id.to_string()).await?;
    audit(&mut tx, Some(user.id), "incident.merge", &format!("#{id} -> #{}", m.into)).await;
    tx.commit().await?;
    ok(json!({ "success": true, "into": m.into, "indicators_moved": moved }))
}

/// Кого можно назначить на инцидент: следователи и администраторы.
async fn list_staff(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_staff()?;
    let rows: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT id, username, role FROM users WHERE role IN ('admin', 'investigator') ORDER BY username")
            .fetch_all(&st.db)
            .await?;
    let staff: Vec<Value> = rows.into_iter().map(|(id, username, role)| json!({ "id": id, "username": username, "role": role })).collect();
    ok(json!({ "success": true, "staff": staff }))
}

// ---------- выгрузка и загрузка CSV ----------

/// Поле CSV: в кавычках, если внутри есть разделитель, кавычка или перевод строки.
fn csv_field(v: &str) -> String {
    if v.contains([',', '"', '\n', '\r', ';']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_string()
    }
}

/// Разбор CSV: запятая как разделитель, кавычки и переводы строк внутри кавычек.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
        } else {
            match c {
                '"' => quoted = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\r' => {}
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if row.iter().any(|f| !f.trim().is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }
    row.push(field);
    if row.iter().any(|f| !f.trim().is_empty()) {
        rows.push(row);
    }
    rows
}

fn file_response(content_type: &'static str, name: &str, body: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        body,
    )
        .into_response()
}

async fn export_incidents(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_staff()?;
    type Row = (i64, String, String, String, String, Option<String>, Option<String>, Vec<String>, String, String, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT i.id, i.title, i.description, i.status, i.priority, au.username, to_char(i.due_date, 'YYYY-MM-DD'),
                i.tags, {created}, u.username,
                (SELECT string_agg(x.type || ':' || x.value, '; ' ORDER BY x.id) FROM indicators x WHERE x.incident_id = i.id)
         FROM incidents i JOIN users u ON u.id = i.created_by
         LEFT JOIN users au ON au.id = i.assignee_id ORDER BY i.id",
        created = ts("i.created_at")
    ))
    .fetch_all(&st.db)
    .await?;
    // BOM в начале, чтобы Excel открыл кириллицу правильно.
    let mut out = String::from("\u{feff}id,title,description,status,priority,assignee,due_date,tags,created_at,created_by,indicators\n");
    for (id, title, description, status, priority, assignee, due, tags, created_at, created_by, indicators) in &rows {
        let cells = [
            id.to_string(), title.clone(), description.clone(), status.clone(), priority.clone(),
            assignee.clone().unwrap_or_default(), due.clone().unwrap_or_default(), tags.join("; "),
            created_at.clone(), created_by.clone(), indicators.clone().unwrap_or_default(),
        ];
        out.push_str(&cells.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "incident.export", &format!("{} строк", rows.len())).await;
    Ok(file_response("text/csv; charset=utf-8", "incidents.csv", out.into_bytes()))
}

/// Загрузка инцидентов из CSV. Столбцы: title (обязателен), description, indicators
/// («phone:+7…; domain:site.kz»), priority, tags («банк; звонок»). Строка с ошибкой
/// пропускается, остальные загружаются.
async fn import_incidents(State(st): State<AppState>, user: AuthUser, body: String) -> ApiResult {
    user.require_staff()?;
    let rows = parse_csv(&body);
    let Some(head) = rows.first() else {
        return Err(ApiError::bad("Файл пуст"));
    };
    let col = |name: &str| head.iter().position(|h| h.trim().eq_ignore_ascii_case(name));
    let Some(c_title) = col("title") else {
        return Err(ApiError::bad("В первой строке нужен столбец title"));
    };
    let (c_descr, c_ind, c_prio, c_tags) = (col("description"), col("indicators"), col("priority"), col("tags"));
    if rows.len() - 1 > MAX_IMPORT_ROWS {
        return Err(ApiError::bad(format!("Не больше {MAX_IMPORT_ROWS} строк за раз")));
    }
    let cell = |row: &[String], c: Option<usize>| c.and_then(|i| row.get(i)).map(|v| v.trim().to_string()).unwrap_or_default();

    let mut created_ids = Vec::new();
    let mut errors = Vec::new();
    for (n, row) in rows.iter().enumerate().skip(1) {
        let line = n + 1;
        let title = cell(row, Some(c_title));
        let parsed: Result<_, ApiError> = (|| {
            if title.is_empty() || title.chars().count() > 200 {
                return Err(ApiError::bad("Название: от 1 до 200 символов"));
            }
            let priority = match cell(row, c_prio).to_lowercase().as_str() {
                "" => "normal".to_string(),
                p if PRIORITIES.contains(&p) => p.to_string(),
                p => return Err(ApiError::bad(format!("Неизвестный приоритет «{p}»"))),
            };
            let tags = clean_tags(&cell(row, c_tags).split([';', '|']).map(String::from).collect::<Vec<_>>())?;
            let mut inds = Vec::new();
            for part in cell(row, c_ind).split(';').map(str::trim).filter(|p| !p.is_empty()) {
                let (kind, value) = part
                    .split_once(':')
                    .ok_or_else(|| ApiError::bad(format!("Индикатор «{part}»: нужен вид тип:значение")))?;
                inds.push(IndicatorIn { kind: kind.trim().to_lowercase(), value: value.trim().to_string() });
            }
            Ok((priority, tags, prepare(&inds)?))
        })();
        let (priority, tags, items) = match parsed {
            Ok(v) => v,
            Err(e) => {
                errors.push(json!({ "line": line, "message": e.message }));
                continue;
            }
        };
        let hashes = hash_indicators(&st, &items).await;
        let mut tx = st.db.begin().await?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO incidents (title, description, created_by, priority, tags) VALUES ($1, $2, $3, $4, $5) RETURNING id",
        )
        .bind(&title)
        .bind(cell(row, c_descr))
        .bind(user.id)
        .bind(&priority)
        .bind(&tags)
        .fetch_one(&mut *tx)
        .await?;
        for ((kind, value), hash) in items.iter().zip(&hashes) {
            insert_indicator(&mut tx, id, kind, value, hash).await?;
        }
        event(&mut tx, id, Some(user.id), "created", "загружен из CSV").await?;
        tx.commit().await?;
        created_ids.push(id);
    }
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "incident.import", &format!("создано {}, ошибок {}", created_ids.len(), errors.len())).await;
    ok(json!({ "success": true, "created": created_ids.len(), "ids": created_ids, "errors": errors }))
}

// ---------- PDF-отчёты ----------

fn status_ru(s: &str) -> &str {
    match s { "open" => "открыт", "closed" => "закрыт", other => other }
}
fn priority_ru(p: &str) -> &str {
    match p { "low" => "низкий", "normal" => "обычный", "high" => "высокий", "critical" => "критический", other => other }
}
fn reason_ru(r: &str) -> &str {
    match r { "exact" => "точное совпадение", "similar_domain" => "похожий домен", "same_host" => "тот же сайт", other => other }
}
fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

/// Событие ленты словами.
fn event_ru(kind: &str, body: &str) -> String {
    match kind {
        "created" if body.is_empty() => "Инцидент создан".into(),
        "created" => format!("Инцидент создан ({body})"),
        "comment" => format!("Комментарий: {body}"),
        "status" => format!("Статус: {}", status_ru(body)),
        "priority" => format!("Приоритет: {}", priority_ru(body)),
        "assignee" if body.is_empty() => "Следователь снят".into(),
        "assignee" => format!("Назначен следователь: {body}"),
        "due_date" if body.is_empty() => "Срок убран".into(),
        "due_date" => format!("Срок: {body}"),
        "tags" => format!("Теги: {}", if body.is_empty() { "нет" } else { body }),
        "title" => format!("Название изменено: {body}"),
        "description" => "Описание изменено".into(),
        "indicator_added" => format!("Добавлен индикатор: {body}"),
        "indicator_removed" => "Индикатор убран".into(),
        "merged_into" => format!("Влит в инцидент #{body}"),
        "merged_from" => format!("В него влит инцидент #{body}"),
        other => format!("{other} {body}"),
    }
}

const REPORT_NOTE: &str = "Связь между инцидентами — это совпадение признаков, а не доказательство. Вывод делает следователь.";

async fn render_report(st: &AppState, user: &AuthUser, report: report::Report, name: String, what: &str) -> ApiResult {
    // Сборка PDF грузит процессор: уводим её с потоков, которые принимают запросы.
    let pdf = tokio::task::spawn_blocking(move || report::render(&report))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Не удалось собрать PDF"))?;
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "report.pdf", what).await;
    Ok(file_response("application/pdf", &name, pdf))
}

async fn report_stamp(st: &AppState, user: &AuthUser) -> Result<String, ApiError> {
    let now: String = sqlx::query_scalar(&format!("SELECT {}", ts("now()"))).fetch_one(&st.db).await?;
    Ok(format!("Threat Intelligence Platform · отчёт от {now} UTC · сформировал {}", user.username))
}

async fn incident_report(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_staff()?;
    let v = incident_view(&st, id).await?;
    let inc = &v["incident"];
    let list = |key: &str| v[key].as_array().cloned().unwrap_or_default();
    let mut facts = vec![
        ("Статус".to_string(), status_ru(&text(&inc["status"])).to_string()),
        ("Приоритет".to_string(), priority_ru(&text(&inc["priority"])).to_string()),
        ("Следователь".to_string(), inc["assignee"]["username"].as_str().unwrap_or("не назначен").to_string()),
        ("Срок".to_string(), inc["due_date"].as_str().unwrap_or("не задан").to_string()),
        ("Создан".to_string(), format!("{} UTC, {}", text(&inc["created_at"]), text(&inc["created_by"]))),
    ];
    let tags: Vec<String> = inc["tags"].as_array().map(|a| a.iter().map(text).collect()).unwrap_or_default();
    if !tags.is_empty() {
        facts.push(("Теги".to_string(), tags.join(", ")));
    }
    if let Some(net) = v["network"]["id"].as_i64() {
        facts.push(("Сеть".to_string(), format!("#{net}, инцидентов в сети: {}", v["network"]["incidents"])));
    }
    if let Some(r) = inc["request_id"].as_i64() {
        facts.push(("Основание".to_string(), format!("заявка #{r}")));
    }

    let mut indicators = vec![vec!["Тип".to_string(), "Значение".to_string(), "Отпечаток SHA-256".to_string()]];
    indicators.extend(list("indicators").iter().map(|i| vec![text(&i["type"]), text(&i["value"]), text(&i["sha256"])]));
    let mut matches = vec![vec!["Инцидент".to_string(), "Уверенность".to_string(), "Общие признаки".to_string()]];
    matches.extend(list("matches").iter().map(|m| {
        let shared: Vec<String> = m["shared"]
            .as_array()
            .map(|a| a.iter().map(|s| format!("{}: {}", reason_ru(&text(&s["reason"])), text(&s["value"]))).collect())
            .unwrap_or_default();
        vec![
            format!("#{} {}", m["incident_id"], text(&m["title"])),
            format!("{}%", (m["confidence"].as_f64().unwrap_or(0.0) * 100.0).round()),
            shared.join("; "),
        ]
    }));
    let mut timeline = vec![vec!["Время (UTC)".to_string(), "Кто".to_string(), "Событие".to_string()]];
    timeline.extend(list("timeline").iter().map(|e| {
        vec![text(&e["created_at"]), e["user"].as_str().unwrap_or("—").to_string(), event_ru(&text(&e["kind"]), &text(&e["body"]))]
    }));

    let description = text(&inc["description"]);
    let found = matches.len() - 1;
    // В отчёт идут самые уверенные связи: длинный список остаётся в платформе.
    const MAX_REPORT_MATCHES: usize = 30;
    matches.truncate(MAX_REPORT_MATCHES + 1);
    let matches_note = if found == 0 {
        "Совпадений с другими инцидентами нет.".to_string()
    } else if found > MAX_REPORT_MATCHES {
        format!("{REPORT_NOTE} Показаны первые {MAX_REPORT_MATCHES} из {found}; полный список — в платформе.")
    } else {
        REPORT_NOTE.to_string()
    };
    let report = report::Report {
        title: format!("Инцидент #{id} · {}", text(&inc["title"])),
        subtitle: report_stamp(&st, &user).await?,
        facts,
        sections: vec![
            report::Section {
                title: "Описание".into(),
                note: if description.is_empty() { "Без описания.".into() } else { description },
                widths: vec![],
                rows: vec![],
            },
            report::Section {
                title: format!("Индикаторы ({})", indicators.len() - 1),
                note: if indicators.len() == 1 { "Индикаторов нет.".into() } else { String::new() },
                widths: vec![2, 6, 7],
                rows: indicators,
            },
            report::Section {
                title: format!("Возможные связи ({found})"),
                note: matches_note,
                widths: vec![5, 3, 8],
                rows: matches,
            },
            report_data::osint_section(&st.db, id).await?,
            report::Section { title: "Лента событий".into(), note: String::new(), widths: vec![4, 3, 8], rows: timeline },
        ],
        footer: REPORT_NOTE.into(),
    };
    render_report(&st, &user, report, format!("incident-{id}.pdf"), &format!("инцидент #{id}")).await
}

async fn network_report(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_staff()?;
    let analysis = analysis(&st).await?;
    let cluster = analysis
        .clusters
        .iter()
        .find(|c| c.id == id && c.incidents.len() > 1)
        .ok_or_else(|| ApiError::not_found("Сеть"))?;
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(&format!(
        "SELECT id, title, status, {created} FROM incidents WHERE id = ANY($1) ORDER BY id",
        created = ts("created_at")
    ))
    .bind(&cluster.incidents)
    .fetch_all(&st.db)
    .await?;
    let titles: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    let title = common_title(&titles);
    let open = rows.iter().filter(|r| r.2 == "open").count();
    let scored = analysis.source == "graph-service";

    let mut indicators = vec![vec!["Тип".to_string(), "Значение".to_string(), "Инц.".to_string(), "Вес".to_string(), "Мост".to_string()]];
    indicators.extend(cluster.indicators.iter().map(|i| {
        vec![
            text(&i["type"]),
            text(&i["value"]),
            i["degree"].to_string(),
            if scored { format!("{}%", (i["betweenness"].as_f64().unwrap_or(0.0) * 100.0).round()) } else { "—".into() },
            if i["bridge"] == true { "да".into() } else { String::new() },
        ]
    }));
    let mut incidents = vec![vec!["№".to_string(), "Название".to_string(), "Статус".to_string(), "Создан (UTC)".to_string()]];
    let all_incidents = rows.len();
    const MAX_REPORT_INCIDENTS: usize = 60;
    incidents.extend(rows.iter().take(MAX_REPORT_INCIDENTS).map(|(id, t, s, c)| vec![format!("#{id}"), t.clone(), status_ru(s).to_string(), c.clone()]));

    let report = report::Report {
        title: format!("Сеть #{id} · {title}"),
        subtitle: report_stamp(&st, &user).await?,
        facts: vec![
            ("Инцидентов".to_string(), format!("{}, из них открыто {open}", rows.len())),
            ("Индикаторов".to_string(), cluster.indicators.len().to_string()),
            (
                "Как найдена".to_string(),
                if scored {
                    "Graph Engine: сообщество в графе «инцидент — индикатор» (алгоритм Louvain)".to_string()
                } else {
                    "запасной расчёт ядра: всё, что связано общими индикаторами".to_string()
                },
            ),
        ],
        sections: vec![
            report::Section {
                title: "Индикаторы сети".into(),
                note: "Инц. — в скольких инцидентах встречается. Вес — доля кратчайших цепочек сети, которые проходят через индикатор. Мост — индикатор встречается и в других сетях.".into(),
                widths: vec![2, 7, 2, 2, 2],
                rows: indicators,
            },
            report::Section {
                title: format!("Инциденты сети ({all_incidents})"),
                note: if all_incidents > MAX_REPORT_INCIDENTS {
                    format!("Показаны первые {MAX_REPORT_INCIDENTS} из {all_incidents}; полный список — в платформе.")
                } else {
                    String::new()
                },
                widths: vec![2, 8, 3, 5],
                rows: incidents,
            },
        ],
        footer: REPORT_NOTE.into(),
    };
    render_report(&st, &user, report, format!("network-{id}.pdf"), &format!("сеть #{id}")).await
}

// ---------- уведомления ----------

async fn list_notifications(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let rows: Vec<(i64, String, Option<i64>, bool, String)> = sqlx::query_as(&format!(
        "SELECT id, text, incident_id, read_at IS NOT NULL, {created}
         FROM notifications WHERE user_id = $1 ORDER BY id DESC LIMIT 50",
        created = ts("created_at")
    ))
    .bind(user.id)
    .fetch_all(&st.db)
    .await?;
    let unread: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notifications WHERE user_id = $1 AND read_at IS NULL")
        .bind(user.id)
        .fetch_one(&st.db)
        .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, text, incident_id, read, created_at)| {
            json!({ "id": id, "text": text, "incident_id": incident_id, "read": read, "created_at": created_at })
        })
        .collect();
    ok(json!({ "success": true, "unread": unread, "items": items }))
}

async fn read_notifications(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    sqlx::query("UPDATE notifications SET read_at = now() WHERE user_id = $1 AND read_at IS NULL")
        .bind(user.id)
        .execute(&st.db)
        .await?;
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
    event(&mut db, id, Some(user.id), "indicator_removed", "").await?;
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
    event(&mut db, id, Some(user.id), "indicator_added", &items[0].1).await?;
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

/// Запрос пришёл от сервиса платформы: проверка общего токена без утечки по времени.
fn require_service(st: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let sent = headers.get("x-service-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    let expected = st.service_token.as_str();
    let same = !expected.is_empty()
        && sent.len() == expected.len()
        && sent.bytes().zip(expected.bytes()).fold(0, |acc, (a, b)| acc | (a ^ b)) == 0;
    if same { Ok(()) } else { Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Нужен токен сервиса")) }
}

/// Внутреннее API: сервис сам сообщает ядру свой адрес. Доступ по общему токену.
async fn internal_register(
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

/// Проверка журнала: каждая запись должна сходиться с отпечатком предыдущей.
async fn verify_audit(State(st): State<AppState>, user: AuthUser) -> ApiResult {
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
    let row: Option<(String, String, String, String, i64)> =
        sqlx::query_as("SELECT title, description, indicators, status, created_by FROM requests WHERE id = $1")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let (title, description, stored, status, author) = row.ok_or_else(|| ApiError::not_found("Заявка"))?;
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
    event(&mut tx, incident_id, Some(user.id), "created", &format!("по заявке #{id}")).await?;
    notify(&mut tx, Some(author), user.id, &format!("Ваша заявка #{id} принята: создан инцидент #{incident_id}"), Some(incident_id)).await?;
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
    let author: Option<i64> = sqlx::query_scalar("SELECT created_by FROM requests WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *db)
        .await?;
    let author = author.ok_or_else(|| ApiError::not_found("Заявка"))?;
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
    notify(&mut db, Some(author), user.id, &format!("Ваша заявка #{id} отклонена"), None).await?;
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
        // Самые частые индикаторы видят только следователь и администратор.
        "top_indicators": top
            .into_iter()
            .filter(|_| user.is_staff())
            .map(|(t, v, c)| json!({ "type": t, "value": v, "incidents": c }))
            .collect::<Vec<_>>(),
        "incidents": counts[0],
        "open": counts[1],
        "indicators": counts[2],
        "links": counts[3],
        "services_up": counts[4],
        "services": counts[5],
        "pending_requests": pending,
        "new_findings": if user.is_staff() {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM findings WHERE status = 'new'").fetch_one(&mut *db).await?
        } else { 0 },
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

async fn search(State(st): State<AppState>, user: AuthUser, Query(p): Query<SearchQ>) -> ApiResult {
    user.require_staff()?;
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

async fn indicator_page(State(st): State<AppState>, user: AuthUser, Query(p): Query<IndicatorQ>) -> ApiResult {
    user.require_staff()?;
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
    // Сохранённые сведения о домене, если следователь их уже запрашивал.
    let host = host_of(&p.kind, &p.value);
    let enrichment = match &host {
        Some(h) => load_enrichments(&st.db, std::slice::from_ref(h)).await?.get(h).cloned(),
        None => None,
    };
    let osint = match osint_target(&p.kind, &p.value) {
        Some((k, v)) => load_osint(&st.db, &k, &v).await?,
        None => None,
    };
    let username_osint = if p.kind == "username" { Some(load_username_osint(&st.db, &p.value).await?) } else { None };
    let seen_in_sources = sightings(&st.db, &p.value, host.as_deref()).await?;
    ok(json!({
        "success": true,
        "osint": osint,
        "username_osint": username_osint,
        "sightings": seen_in_sources,
        "indicator": { "type": p.kind, "value": p.value, "sha256": sha, "host": host },
        "incidents": incidents,
        "related": related,
        "enrichment": enrichment,
    }))
}

/// Граф «инцидент — индикатор» для визуализатора. Пока строит ядро по точным
/// совпадениям; позже эту работу заберёт Graph Engine.
async fn graph(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_staff()?;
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

// ---------- разбор текста и обогащение (Analyzer Service) ----------

/// Имя сайта из домена или ссылки; для остальных типов — ничего.
fn host_of(kind: &str, value: &str) -> Option<String> {
    if kind != "domain" && kind != "url" {
        return None;
    }
    normalize("domain", value).ok()
}

/// Сохранённые сведения о доменах: хост -> данные с датой запроса.
async fn load_enrichments(db: &PgPool, hosts: &[String]) -> Result<serde_json::Map<String, Value>, ApiError> {
    let mut out = serde_json::Map::new();
    if hosts.is_empty() {
        return Ok(out);
    }
    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(&format!(
        "SELECT e.host, e.data, {fetched}, u.username FROM enrichments e
         LEFT JOIN users u ON u.id = e.fetched_by WHERE e.host = ANY($1)",
        fetched = ts("e.fetched_at")
    ))
    .bind(hosts)
    .fetch_all(db)
    .await?;
    for (host, data, fetched_at, by) in rows {
        let mut v: Value = serde_json::from_str(&data).unwrap_or_else(|_| json!({}));
        v["fetched_at"] = json!(fetched_at);
        v["fetched_by"] = json!(by);
        out.insert(host, v);
    }
    Ok(out)
}

#[derive(Deserialize)]
struct ExtractIn {
    text: String,
}

/// Находит в тексте жалобы телефоны, сайты, почту, ники и карты.
async fn extract_indicators(State(st): State<AppState>, _user: AuthUser, ApiJson(e): ApiJson<ExtractIn>) -> ApiResult {
    if e.text.chars().count() > 20_000 {
        return Err(ApiError::bad("Текст: не длиннее 20 000 символов"));
    }
    let Some(v) = call_service(&st, "analyzer-service", "/text/extract", &json!({ "text": e.text })).await else {
        // Без сервиса ядро текст не разбирает: индикаторы можно ввести руками.
        return ok(json!({ "success": true, "available": false, "indicators": [], "markers": [] }));
    };
    // Найденное проходит ту же проверку, что и введённое руками; непригодное отбрасываем.
    let mut seen = HashSet::new();
    let indicators: Vec<Value> = v["indicators"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|i| {
                    let kind = i["type"].as_str()?;
                    let value = normalize(kind, i["value"].as_str()?).ok()?;
                    seen.insert((kind.to_string(), value.clone()))
                        .then(|| json!({ "type": kind, "value": value, "what": i["what"] }))
                })
                .collect()
        })
        .unwrap_or_default();
    ok(json!({ "success": true, "available": true, "indicators": indicators, "markers": v["markers"] }))
}

#[derive(Deserialize)]
struct EnrichIn {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

/// Запрашивает сведения о домене во внешних источниках (DNS, RDAP) и сохраняет их.
/// Только по явной просьбе следователя: наружу уходит имя домена.
async fn enrich_indicator(State(st): State<AppState>, user: AuthUser, ApiJson(e): ApiJson<EnrichIn>) -> ApiResult {
    user.require_staff()?;
    let host = host_of(&e.kind, &e.value).ok_or_else(|| ApiError::bad("Сведения есть только для доменов и ссылок"))?;
    let body = json!({ "domain": host });
    let v = call_service_within(&st, "analyzer-service", "/enrich/domain", &body, Duration::from_secs(25))
        .await
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Analyzer Service недоступен"))?;
    let data = v["result"].clone();
    let mut db = st.db.acquire().await?;
    sqlx::query(
        "INSERT INTO enrichments (host, data, fetched_by) VALUES ($1, $2, $3)
         ON CONFLICT (host) DO UPDATE SET data = excluded.data, fetched_by = excluded.fetched_by, fetched_at = now()",
    )
    .bind(&host)
    .bind(data.to_string())
    .bind(user.id)
    .execute(&mut *db)
    .await?;
    audit(&mut db, Some(user.id), "indicator.enrich", &host).await;
    let stored = load_enrichments(&st.db, std::slice::from_ref(&host)).await?;
    ok(json!({ "success": true, "host": host, "enrichment": stored.get(&host) }))
}

// ---------- проверка номеров (OSINT Service) ----------

/// Сколько номеров за один проход получают офлайн-анализ.
const OSINT_OFFLINE_BATCH: i64 = 100;
/// Что отправить OSINT Service для поиска упоминаний: номер и публичные Telegram-каналы,
/// которые администратор задал для Collector Service (в них ищется номер через t.me/s/<канал>?q=).
async fn mentions_body(db: &PgPool, kind: &str, value: &str) -> Result<Value, ApiError> {
    let channels = collector_config(db).await?.channels;
    Ok(json!({ "type": kind, "value": value, "tg_channels": channels }))
}

/// Какие типы индикаторов проверяет OSINT Service и есть ли у типа разбор без поиска по сайтам.
const OSINT_TYPES: [&str; 4] = ["phone", "email", "name", "domain"];

/// Что проверять для индикатора: ссылка проверяется по её сайту (история сайта в веб-архивах).
fn osint_target(kind: &str, value: &str) -> Option<(String, String)> {
    if kind == "url" {
        return host_of(kind, value).map(|h| ("domain".to_string(), h));
    }
    OSINT_TYPES.contains(&kind).then(|| (kind.to_string(), value.to_string()))
}
const OSINT_ANALYZE_TYPES: [&str; 2] = ["phone", "email"];
fn job_key(kind: &str, value: &str) -> String {
    format!("{kind}:{value}")
}

/// Поиск упоминаний идёт минутами, поэтому по кнопке он запускается в фоне.
/// Здесь — номера, для которых поиск идёт сейчас (None) или последний поиск не удался (Some(причина)).
fn mention_jobs() -> &'static std::sync::Mutex<HashMap<String, Option<String>>> {
    static JOBS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Option<String>>>> = std::sync::OnceLock::new();
    JOBS.get_or_init(Default::default)
}
/// Сколько ждать поиска упоминаний одного номера.
const OSINT_MENTIONS_TIMEOUT: Duration = Duration::from_secs(900);

// ---------- ники: на каких сайтах есть профиль (OSINT Service + Maigret) ----------

/// Проверка ника — сотни запросов к сайтам и несколько минут, поэтому только по кнопке и в фоне.
const USERNAME_TIMEOUT: Duration = Duration::from_secs(1200);

async fn load_username_osint(db: &PgPool, username: &str) -> Result<Value, ApiError> {
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(&format!(
        "SELECT o.result, {at}, u.username FROM username_osint o LEFT JOIN users u ON u.id = o.checked_by WHERE o.username = $1",
        at = ts("o.checked_at")
    ))
    .bind(username)
    .fetch_optional(db)
    .await?;
    let job = mention_jobs().lock().unwrap().get(&format!("username:{username}")).cloned();
    let mut out = json!({ "pending": matches!(job, Some(None)), "error": job.flatten(), "result": null, "checked_at": null, "checked_by": null });
    if let Some((result, at, by)) = row {
        out["result"] = serde_json::from_str(&result).unwrap_or(Value::Null);
        out["checked_at"] = json!(at);
        out["checked_by"] = json!(by);
    }
    Ok(out)
}

/// Проверить ник из базы: на каких сайтах есть профиль с таким именем. Идёт в фоне.
async fn username_check(State(st): State<AppState>, user: AuthUser, ApiJson(o): ApiJson<OsintIn>) -> ApiResult {
    user.require_staff()?;
    let nick = normalize("username", &o.value).map_err(ApiError::bad)?;
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM indicators WHERE type = 'username' AND value = $1)")
        .bind(&nick)
        .fetch_one(&st.db)
        .await?;
    // Вариант ника, которого нет в базе, проверяется, только если он построен из ФИО или ника из базы.
    let derived = match (&known, &o.from_type, &o.from_value) {
        (false, Some(ft), Some(fv)) => candidates_for(&st, ft, fv).await?.iter().any(|c| c["username"] == nick.as_str()),
        _ => false,
    };
    if !known && !derived {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "Этого ника нет в базе: проверяются ники из инцидентов и варианты, построенные из них"));
    }
    if service_url(&st, "osint-service").await.is_none() {
        return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "OSINT Service недоступен"));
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
    tokio::spawn(async move {
        let failure = match call_service_within(&bg, "osint-service", "/username/check", &json!({ "username": n }), USERNAME_TIMEOUT).await {
            None => Some("OSINT Service не ответил".to_string()),
            Some(v) if v["errors"].as_array().is_some_and(|e| !e.is_empty()) => {
                Some(v["errors"].as_array().unwrap().iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join("; "))
            }
            Some(v) => {
                // Кроме профилей Maigret — находки своих модулей OSINT Service (локальные файлы, соцсети).
                let result = json!({ "profiles": v["profiles"], "sites_checked": v["sites_checked"], "limitations": v["limitations"],
                                     "findings": v.get("findings").cloned().unwrap_or(json!([])),
                                     "extra_errors": v.get("extra_errors").cloned().unwrap_or(json!([])) });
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
                .map(|e| e.to_string())
            }
        };
        let mut jobs = mention_jobs().lock().unwrap();
        match failure {
            Some(why) => { jobs.insert(key, Some(why)); }
            None => { jobs.remove(&key); }
        }
    });
    ok(json!({ "success": true, "started": true, "username": load_username_osint(&st.db, &nick).await? }))
}

/// Упоминания ищем только у номеров, которые офлайн-разбор признал существующими.
const VALID_PHONE: &str = r#"p.offline::jsonb -> 'findings' @> '[{"attribute": "phone.valid", "value": true}]'"#;
/// Повторно искать упоминания номера не чаще, чем раз в столько дней.
const OSINT_RECHECK_DAYS: i64 = 30;

async fn setting(db: &PgPool, key: &str) -> Result<Option<String>, ApiError> {
    Ok(sqlx::query_scalar("SELECT value FROM settings WHERE key = $1").bind(key).fetch_optional(db).await?)
}

async fn set_setting(c: &mut PgConnection, key: &str, value: &str) -> Result<(), ApiError> {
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

struct OsintSettings {
    /// Искать упоминания автоматически. По умолчанию выключено: это внешние запросы.
    mentions_enabled: bool,
    daily_limit: i64,
    /// Автоматически проверяются только номера, которые встречаются хотя бы в стольких инцидентах.
    min_incidents: i64,
}

async fn osint_settings(db: &PgPool) -> Result<OsintSettings, ApiError> {
    let num = |v: Option<String>, d: i64| v.and_then(|x| x.parse().ok()).unwrap_or(d);
    Ok(OsintSettings {
        mentions_enabled: setting(db, "osint.mentions_enabled").await?.as_deref() == Some("true"),
        daily_limit: num(setting(db, "osint.daily_limit").await?, 20),
        min_incidents: num(setting(db, "osint.min_incidents").await?, 2),
    })
}

async fn store_offline(db: &PgPool, kind: &str, value: &str, result: &Value, by: Option<i64>) -> Result<(), ApiError> {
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

async fn store_mentions(db: &PgPool, kind: &str, value: &str, result: &Value, by: Option<i64>) -> Result<(), ApiError> {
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

async fn service_alive(st: &AppState) -> bool {
    let Some(url) = service_url(st, "osint-service").await else { return false };
    matches!(st.http.get(format!("{url}/api/v1/health")).timeout(Duration::from_secs(3)).send().await, Ok(r) if r.status().is_success())
}

/// Почему поиск упоминаний не выполнялся (пустая строка — выполнялся).
fn mentions_skipped(v: &Value) -> Option<String> {
    if v["ran"].as_array().is_some_and(|r| !r.is_empty()) {
        return None;
    }
    let why: Vec<&str> = v["skipped"].as_array().into_iter().flatten().filter_map(|s| s["reason"].as_str()).collect();
    Some(if why.is_empty() { "поиск упоминаний не выполнялся".into() } else { why.join("; ") })
}

/// Ответ сервиса без служебных полей — то, что сохраняем.
fn osint_result(v: &Value) -> Value {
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

async fn load_osint(db: &PgPool, kind: &str, value: &str) -> Result<Option<Value>, ApiError> {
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
    let job = mention_jobs().lock().unwrap().get(&job_key(kind, value)).cloned();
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

#[derive(Deserialize)]
struct OsintIn {
    /// Тип индикатора: phone (по умолчанию), email или name. Для ника — свой маршрут.
    #[serde(rename = "type", default)]
    kind: Option<String>,
    value: String,
    /// Для проверки варианта ника: из какого ФИО или ника он построен (они должны быть в базе).
    #[serde(default)]
    from_type: Option<String>,
    #[serde(default)]
    from_value: Option<String>,
}

/// Варианты ников из ФИО или ника (username-generation-guide в OSINT Service). Только для значений из базы.
async fn candidates_for(st: &AppState, kind: &str, value: &str) -> Result<Vec<Value>, ApiError> {
    if kind != "name" && kind != "username" {
        return Err(ApiError::bad("Варианты ников строятся из ФИО или ника"));
    }
    let value = normalize(kind, value).map_err(ApiError::bad)?;
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM indicators WHERE type = $1 AND value = $2)")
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
struct CandidatesIn {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

/// Варианты ников с отметками: есть ли такой ник в базе и проверяли ли его через Maigret.
async fn username_candidates(State(st): State<AppState>, user: AuthUser, ApiJson(c): ApiJson<CandidatesIn>) -> ApiResult {
    user.require_staff()?;
    let list = candidates_for(&st, &c.kind, &c.value).await?;
    let mut out = Vec::new();
    for cand in list {
        let Some(nick) = cand["username"].as_str().map(String::from) else { continue };
        let incidents: i64 = sqlx::query_scalar("SELECT COUNT(DISTINCT incident_id) FROM indicators WHERE type = 'username' AND value = $1")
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
async fn osint_check(State(st): State<AppState>, user: AuthUser, ApiJson(o): ApiJson<OsintIn>) -> ApiResult {
    user.require_staff()?;
    let asked = o.kind.unwrap_or_else(|| "phone".into());
    if asked != "url" && !OSINT_TYPES.contains(&asked.as_str()) {
        return Err(ApiError::bad("Проверяются номера, почта, ФИО, сайты и ссылки; для ника — своя кнопка"));
    }
    let asked_value = normalize(&asked, &o.value).map_err(ApiError::bad)?;
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM indicators WHERE type = $1 AND value = $2)")
        .bind(&asked)
        .bind(&asked_value)
        .fetch_one(&st.db)
        .await?;
    if !known {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "Этого значения нет в базе: проверяется только то, что есть в инцидентах"));
    }
    let (kind, phone) = osint_target(&asked, &asked_value).ok_or_else(|| ApiError::bad("Нечего проверять"))?;
    let unavailable = || ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "OSINT Service недоступен");
    if OSINT_ANALYZE_TYPES.contains(&kind.as_str()) {
        let body = json!({ "type": kind, "value": phone });
        let v = call_service_within(&st, "osint-service", "/indicator/analyze", &body, Duration::from_secs(20)).await.ok_or_else(unavailable)?;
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
    tokio::spawn(async move {
        let failure = match call_service_within(&bg, "osint-service", "/indicator/mentions", &body, OSINT_MENTIONS_TIMEOUT).await {
            None => Some("OSINT Service не ответил".to_string()),
            Some(v) => match mentions_skipped(&v) {
                // Ни один источник не отработал: прежний результат не затираем.
                Some(why) => Some(if v["errors"].as_array().is_some_and(|e| !e.is_empty()) {
                    v["errors"].as_array().unwrap().iter().filter_map(|e| e.as_str()).collect::<Vec<_>>().join("; ")
                } else {
                    format!("поиск не выполнялся: {why}")
                }),
                None => store_mentions(&bg.db, &k, &ph, &osint_result(&v), Some(who)).await.err().map(|e| e.message),
            },
        };
        let mut jobs = mention_jobs().lock().unwrap();
        match failure {
            Some(why) => { jobs.insert(key, Some(why)); }
            None => { jobs.remove(&key); }
        }
    });
    ok(json!({ "success": true, "started": true, "osint": load_osint(&st.db, &kind, &phone).await? }))
}

async fn get_osint_settings(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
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
struct OsintSettingsIn {
    mentions_enabled: Option<bool>,
    daily_limit: Option<i64>,
    min_incidents: Option<i64>,
}

async fn set_osint_settings(State(st): State<AppState>, user: AuthUser, ApiJson(p): ApiJson<OsintSettingsIn>) -> ApiResult {
    user.require_admin()?;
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

// ---------- находки из открытых источников (Collector Service) ----------

#[derive(Serialize, Deserialize, Clone)]
struct CollectorConfig {
    feeds_enabled: bool,
    ct_enabled: bool,
    dnstwist_enabled: bool,
    telegram_enabled: bool,
    /// Настоящие домены брендов: их и поддомены не трогаем, по ним ищем похожие (dnstwist).
    brands: Vec<String>,
    /// Слова, по которым домен считается похожим на бренд.
    keywords: Vec<String>,
    /// Публичные Telegram-каналы, где публикуют номера и сайты мошенников.
    channels: Vec<String>,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        let list = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect();
        Self {
            feeds_enabled: true,
            ct_enabled: true,
            dnstwist_enabled: true,
            telegram_enabled: true,
            brands: list(&[
                "kaspi.kz", "halykbank.kz", "homebank.kz", "egov.kz", "jusan.kz", "bcc.kz", "freedombank.kz",
                "kazpost.kz", "olx.kz", "krisha.kz", "kolesa.kz",
            ]),
            // Только отличительные слова: «krisha» — ещё и имя, «kolesa» — обычное русское слово.
            keywords: list(&["kaspi", "halyk", "homebank", "egov", "jusan", "freedombank", "kazpost"]),
            channels: Vec::new(),
        }
    }
}

async fn collector_config(db: &PgPool) -> Result<CollectorConfig, ApiError> {
    Ok(setting(db, "collector.config").await?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
}

/// Внутреннее API: что собирать — сервис спрашивает раз в минуту.
async fn internal_collector_config(State(st): State<AppState>, headers: HeaderMap) -> ApiResult {
    require_service(&st, &headers)?;
    ok(serde_json::to_value(collector_config(&st.db).await?).unwrap_or_default())
}

#[derive(Deserialize)]
struct FindingIn {
    source: String,
    #[serde(rename = "type")]
    kind: String,
    value: String,
    #[serde(default)]
    context: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    matched: Option<String>,
    /// Оставить, только если индикатор уже есть в базе (для фидов со всего мира).
    #[serde(default)]
    keep_if_known: bool,
}

#[derive(Deserialize)]
struct FindingsIn {
    items: Vec<FindingIn>,
}

/// Внутреннее API: Collector Service передаёт находки. Повтор той же находки обновляет время и счётчик,
/// но не меняет решение следователя.
async fn internal_findings(State(st): State<AppState>, headers: HeaderMap, ApiJson(p): ApiJson<FindingsIn>) -> ApiResult {
    require_service(&st, &headers)?;
    if p.items.len() > 500 {
        return Err(ApiError::bad("Не больше 500 находок за раз"));
    }
    let mut stored = 0;
    let mut db = st.db.acquire().await?;
    for f in p.items {
        let source: String = f.source.trim().chars().take(80).collect();
        let Ok(value) = normalize(&f.kind, &f.value) else { continue };
        if source.is_empty() || f.kind == "other" {
            continue;
        }
        let host = host_of(&f.kind, &value);
        if f.keep_if_known {
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM indicators WHERE value = $1 OR (type = 'domain' AND value = $2))",
            )
            .bind(&value)
            .bind(&host)
            .fetch_one(&mut *db)
            .await?;
            if !known {
                continue;
            }
        }
        let context: String = f.context.chars().take(1000).collect();
        let url = f.url.filter(|u| u.starts_with("https://") || u.starts_with("http://")).map(|u| u.chars().take(500).collect::<String>());
        let matched = f.matched.map(|m| m.chars().take(100).collect::<String>());
        sqlx::query(
            "INSERT INTO findings (source, type, value, host, matched, context, source_url) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (source, type, value) DO UPDATE SET last_seen = now(), seen = findings.seen + 1",
        )
        .bind(&source)
        .bind(&f.kind)
        .bind(&value)
        .bind(&host)
        .bind(&matched)
        .bind(&context)
        .bind(&url)
        .execute(&mut *db)
        .await?;
        stored += 1;
    }
    ok(json!({ "success": true, "stored": stored }))
}

/// Есть ли индикатор находки в базе (по значению или по сайту).
const FINDING_KNOWN: &str = "EXISTS (SELECT 1 FROM indicators x WHERE x.value = f.value OR (f.host IS NOT NULL AND x.type = 'domain' AND x.value = f.host))";

#[derive(Deserialize)]
struct FindingsQ {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    known: Option<bool>,
    #[serde(default)]
    offset: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

async fn list_findings(State(st): State<AppState>, user: AuthUser, Query(q): Query<FindingsQ>) -> ApiResult {
    user.require_staff()?;
    let status = q.status.unwrap_or_else(|| "new".into());
    if !["new", "accepted", "rejected"].contains(&status.as_str()) {
        return Err(ApiError::bad("Статус: new, accepted или rejected"));
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);
    // Источник задаётся префиксом: «telegram» — все каналы, «feed» — все фиды.
    let source = q.source.filter(|s| !s.is_empty());
    let filter = format!(
        "f.status = $1 AND ($2::text IS NULL OR f.source = $2 OR f.source LIKE $2 || ':%') AND ($3::bool IS NULL OR {FINDING_KNOWN} = $3)"
    );
    let total: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM findings f WHERE {filter}"))
        .bind(&status)
        .bind(&source)
        .bind(q.known)
        .fetch_one(&st.db)
        .await?;
    type Row = (i64, String, String, String, Option<String>, String, Option<String>, String, String, i32, Option<i64>, Option<String>, String, bool);
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT f.id, f.source, f.type, f.value, f.matched, f.context, f.source_url, {first}, {last}, f.seen,
                f.incident_id, u.username, f.comment, {FINDING_KNOWN}
         FROM findings f LEFT JOIN users u ON u.id = f.reviewed_by
         WHERE {filter} ORDER BY {FINDING_KNOWN} DESC, f.last_seen DESC, f.id DESC LIMIT {limit} OFFSET {offset}",
        first = ts("f.first_seen"),
        last = ts("f.last_seen")
    ))
    .bind(&status)
    .bind(&source)
    .bind(q.known)
    .fetch_all(&st.db)
    .await?;
    let counts: Vec<(String, i64)> = sqlx::query_as("SELECT status, COUNT(*) FROM findings GROUP BY status").fetch_all(&st.db).await?;
    let sources: Vec<(String, i64)> = sqlx::query_as(
        "SELECT split_part(source, ':', 1), COUNT(*) FROM findings WHERE status = $1 GROUP BY 1 ORDER BY 2 DESC",
    )
    .bind(&status)
    .fetch_all(&st.db)
    .await?;
    let findings: Vec<Value> = rows
        .into_iter()
        .map(|(id, source, kind, value, matched, context, url, first, last, seen, incident_id, reviewer, comment, known)| {
            json!({ "id": id, "status": status, "source": source, "type": kind, "value": value, "matched": matched, "context": context,
                    "url": url, "first_seen": first, "last_seen": last, "seen": seen, "incident_id": incident_id,
                    "reviewer": reviewer, "comment": comment, "known": known })
        })
        .collect();
    ok(json!({
        "success": true, "findings": findings, "total": total,
        "counts": counts.into_iter().map(|(k, v)| (k, json!(v))).collect::<serde_json::Map<String, Value>>(),
        "sources": sources.into_iter().map(|(s, n)| json!({ "source": s, "count": n })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
struct AcceptFindingIn {
    /// Добавить в существующий инцидент; без него создаётся новый.
    #[serde(default)]
    incident_id: Option<i64>,
    #[serde(default)]
    title: Option<String>,
}

/// Принять находку: индикатор попадает в новый или существующий инцидент.
async fn accept_finding(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(a): ApiJson<AcceptFindingIn>,
) -> ApiResult {
    user.require_staff()?;
    let row: Option<(String, String, String, String, Option<String>, String)> =
        sqlx::query_as("SELECT source, type, value, context, source_url, status FROM findings WHERE id = $1")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let (source, kind, value, context, url, status) = row.ok_or_else(|| ApiError::not_found("Находка"))?;
    if status != "new" {
        return Err(ApiError::new(StatusCode::CONFLICT, "already_reviewed", "Находку уже рассмотрели"));
    }
    let hashes = hash_indicators(&st, &[(kind.clone(), value.clone())]).await;
    let mut tx = st.db.begin().await?;
    let n = sqlx::query("UPDATE findings SET status = 'accepted', reviewed_by = $1, reviewed_at = now() WHERE id = $2 AND status = 'new'")
        .bind(user.id)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "already_reviewed", "Находку уже рассмотрели"));
    }
    let origin = match &url {
        Some(u) => format!("Источник: {source}, {u}"),
        None => format!("Источник: {source}"),
    };
    let incident_id = match a.incident_id {
        Some(inc) => {
            incident_exists(&mut tx, inc).await?;
            insert_indicator(&mut tx, inc, &kind, &value, &hashes[0]).await?;
            event(&mut tx, inc, Some(user.id), "indicator_added", &format!("{value} — из находки #{id}. {origin}")).await?;
            inc
        }
        None => {
            let title = a.title.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).unwrap_or_else(|| format!("Находка: {value}"));
            if title.chars().count() > 200 {
                return Err(ApiError::bad("Название: до 200 символов"));
            }
            let description = format!("{context}\n\n{origin}").trim().to_string();
            let inc: i64 = sqlx::query_scalar("INSERT INTO incidents (title, description, created_by) VALUES ($1, $2, $3) RETURNING id")
                .bind(&title)
                .bind(&description)
                .bind(user.id)
                .fetch_one(&mut *tx)
                .await?;
            insert_indicator(&mut tx, inc, &kind, &value, &hashes[0]).await?;
            event(&mut tx, inc, Some(user.id), "created", &format!("из находки #{id}")).await?;
            inc
        }
    };
    sqlx::query("UPDATE findings SET incident_id = $1 WHERE id = $2").bind(incident_id).bind(id).execute(&mut *tx).await?;
    audit(&mut tx, Some(user.id), "finding.accept", &format!("находка #{id} {value} -> инцидент #{incident_id}")).await;
    tx.commit().await?;
    ok(json!({ "success": true, "incident_id": incident_id }))
}

#[derive(Deserialize)]
struct RejectFindingsIn {
    ids: Vec<i64>,
    #[serde(default)]
    comment: String,
}

/// Отклонить одну или несколько находок (ложное совпадение, не мошенничество).
async fn reject_findings(State(st): State<AppState>, user: AuthUser, ApiJson(r): ApiJson<RejectFindingsIn>) -> ApiResult {
    user.require_staff()?;
    if r.ids.is_empty() || r.ids.len() > 500 {
        return Err(ApiError::bad("Нужно от 1 до 500 находок"));
    }
    let comment: String = r.comment.trim().chars().take(500).collect();
    let mut tx = st.db.begin().await?;
    let n = sqlx::query(
        "UPDATE findings SET status = 'rejected', reviewed_by = $1, reviewed_at = now(), comment = $2
         WHERE id = ANY($3) AND status = 'new'",
    )
    .bind(user.id)
    .bind(&comment)
    .bind(&r.ids)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    audit(&mut tx, Some(user.id), "finding.reject", &format!("отклонено находок: {n}{}", if comment.is_empty() { String::new() } else { format!(" ({comment})") })).await;
    tx.commit().await?;
    ok(json!({ "success": true, "rejected": n }))
}

async fn get_collector_settings(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_admin()?;
    let cfg = collector_config(&st.db).await?;
    let health = match service_url(&st, "collector-service").await {
        Some(u) => match st.http.get(format!("{u}/api/v1/health")).timeout(Duration::from_secs(3)).send().await {
            Ok(r) => r.json::<Value>().await.ok(),
            Err(_) => None,
        },
        None => None,
    };
    ok(json!({ "success": true, "config": cfg, "service_up": health.is_some(), "health": health }))
}

async fn set_collector_settings(State(st): State<AppState>, user: AuthUser, ApiJson(mut c): ApiJson<CollectorConfig>) -> ApiResult {
    user.require_admin()?;
    let clean = |xs: Vec<String>, max: usize| -> Vec<String> {
        let mut out: Vec<String> = xs.into_iter().map(|x| x.trim().to_lowercase()).filter(|x| !x.is_empty() && x.len() <= 100).collect();
        out.dedup();
        out.truncate(max);
        out
    };
    c.brands = clean(c.brands, 30).into_iter().filter_map(|b| normalize("domain", &b).ok()).collect();
    c.keywords = clean(c.keywords, 50);
    if c.keywords.iter().any(|k| k.chars().count() < 4) {
        return Err(ApiError::bad("Ключевые слова — не короче 4 букв, иначе совпадений будет слишком много"));
    }
    c.channels = c.channels.into_iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).take(50).collect();
    let mut tx = st.db.begin().await?;
    set_setting(&mut tx, "collector.config", &serde_json::to_string(&c).unwrap_or_default()).await?;
    let on: Vec<&str> = [("фиды", c.feeds_enabled), ("сертификаты", c.ct_enabled), ("dnstwist", c.dnstwist_enabled), ("telegram", c.telegram_enabled)]
        .into_iter()
        .filter_map(|(n, e)| e.then_some(n))
        .collect();
    audit(&mut tx, Some(user.id), "collector.settings", &format!(
        "включено: {}; брендов {}, слов {}, каналов {}", if on.is_empty() { "ничего".into() } else { on.join(", ") },
        c.brands.len(), c.keywords.len(), c.channels.len()
    )).await;
    tx.commit().await?;
    ok(json!({ "success": true, "config": c }))
}

#[derive(Deserialize)]
struct CollectorRunIn {
    source: String,
}

/// Запустить сбор сейчас, не дожидаясь расписания.
async fn run_collector(State(st): State<AppState>, user: AuthUser, ApiJson(r): ApiJson<CollectorRunIn>) -> ApiResult {
    user.require_admin()?;
    if !["feeds", "dnstwist", "telegram"].contains(&r.source.as_str()) {
        return Err(ApiError::bad("Источник: feeds, dnstwist или telegram"));
    }
    call_service(&st, "collector-service", "/collector/run", &json!({ "source": r.source }))
        .await
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Collector Service недоступен"))?;
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "collector.run", &r.source).await;
    ok(json!({ "success": true }))
}

/// Где индикатор встречался в открытых источниках — для страницы индикатора.
async fn sightings(db: &PgPool, value: &str, host: Option<&str>) -> Result<Vec<Value>, ApiError> {
    let rows: Vec<(i64, String, String, Option<String>, String, String, i32)> = sqlx::query_as(&format!(
        "SELECT id, source, context, source_url, status, {last}, seen FROM findings
         WHERE value = $1 OR ($2::text IS NOT NULL AND host = $2) ORDER BY last_seen DESC LIMIT 20",
        last = ts("last_seen")
    ))
    .bind(value)
    .bind(host)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, source, context, url, status, last, seen)| json!({ "id": id, "source": source, "context": context, "url": url, "status": status, "last_seen": last, "seen": seen }))
        .collect())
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

async fn list_networks(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_staff()?;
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

async fn get_network(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_staff()?;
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
    // Описание сети словами — шаблон из Analyzer Service, не вывод ИИ.
    let bridges_to: Vec<i64> = {
        let mut nets: Vec<i64> = analysis
            .bridges
            .iter()
            .filter_map(|b| b["networks"].as_array())
            .filter(|nets| nets.iter().any(|n| n.as_i64() == Some(cluster.id)))
            .flat_map(|nets| nets.iter().filter_map(Value::as_i64))
            .filter(|n| *n != cluster.id)
            .collect();
        nets.sort_unstable();
        nets.dedup();
        nets
    };
    let facts = json!({
        "title": title, "incidents": cluster.incidents.len(), "open": open,
        "indicators": cluster.indicators, "bridges_to": bridges_to,
    });
    let summary = call_service(&st, "analyzer-service", "/threat/summary", &facts)
        .await
        .and_then(|v| v["summary"].as_str().map(String::from));
    ok(json!({
        "success": true,
        "summary": summary,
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
async fn find_path(State(st): State<AppState>, user: AuthUser, Query(p): Query<PathQ>) -> ApiResult {
    user.require_staff()?;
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

/// Что браузеру разрешено на страницах платформы: скрипты и данные только со своего
/// адреса. Стили в атрибутах нужны React, blob — фоновому потоку раскладки графа,
/// data — картинке QR-кода.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
                   img-src 'self' data: blob:; connect-src 'self'; worker-src 'self' blob:; \
                   frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";

fn security_header(name: &'static str, value: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(HeaderName::from_static(name), HeaderValue::from_static(value))
}

pub fn build_app(state: AppState, web_dir: &str) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/me", get(me))
        .route("/me/password", post(change_password))
        .route("/me/telegram", get(telegram_profile).post(telegram_code).delete(telegram_unlink))
        .route("/settings/telegram", get(telegram_settings).patch(update_telegram_settings))
        .route("/me/totp/setup", post(totp_setup))
        .route("/me/totp/enable", post(totp_enable))
        .route("/me/totp/disable", post(totp_disable))
        .route("/me/sessions", get(my_sessions))
        .route("/me/sessions/others", delete(close_other_sessions))
        .route("/me/sessions/{id}", delete(close_session))
        .route("/users/{id}/password", post(admin_set_password))
        .route("/incidents", get(list_incidents).post(create_incident))
        .route("/incidents/{id}", get(get_incident).patch(update_incident).delete(delete_incident))
        .route("/incidents/{id}/indicators/{indicator_id}", delete(delete_indicator))
        .route("/incidents/{id}/comments", post(add_comment))
        .route("/incidents/{id}/merge", post(merge_incident))
        .route("/staff", get(list_staff))
        .route("/incidents/{id}/report.pdf", get(incident_report))
        .route("/networks/{id}/report.pdf", get(network_report))
        .route("/export/incidents.csv", get(export_incidents))
        .route("/import/incidents", post(import_incidents))
        .route("/notifications", get(list_notifications))
        .route("/notifications/read", post(read_notifications))
        .route("/requests", get(list_requests).post(create_request))
        .route("/requests/{id}/accept", post(accept_request))
        .route("/requests/{id}/reject", post(reject_request))
        .route("/users", get(list_users))
        .route("/users/{id}", patch(set_role))
        .route("/incidents/{id}/indicators", post(add_indicator))
        .route("/services", get(list_services).post(register_service))
        .route("/audit", get(list_audit))
        .route("/audit/verify", get(verify_audit))
        .route("/stats", get(stats))
        .route("/search", get(search))
        .route("/indicator", get(indicator_page))
        .route("/indicator/enrich", post(enrich_indicator))
        .route("/indicator/osint", post(osint_check))
        .route("/indicator/username", post(username_check))
        .route("/indicator/username-candidates", post(username_candidates))
        .route("/findings", get(list_findings))
        .route("/findings/{id}/accept", post(accept_finding))
        .route("/findings/reject", post(reject_findings))
        .route("/settings/collector", get(get_collector_settings).put(set_collector_settings))
        .route("/version", get(version))
        .route("/collector/run", post(run_collector))
        .route("/settings/osint", get(get_osint_settings).patch(set_osint_settings))
        .route("/extract", post(extract_indicators))
        .route("/graph", get(graph))
        .route("/networks", get(list_networks))
        .route("/networks/{id}", get(get_network))
        .route("/path", get(find_path))
        .route("/internal/services/register", post(internal_register))
        .route("/internal/collector/config", get(internal_collector_config))
        .route("/internal/findings", post(internal_findings))
        .fallback(api_not_found);
    Router::new()
        .nest("/api/v1", api)
        .fallback_service(ServeDir::new(web_dir))
        .layer(RequestBodyLimitLayer::new(MAX_BODY))
        .layer(security_header("content-security-policy", CSP))
        .layer(security_header("x-content-type-options", "nosniff"))
        .layer(security_header("x-frame-options", "DENY"))
        .layer(security_header("referrer-policy", "no-referrer"))
        .layer(security_header("permissions-policy", "camera=(), microphone=(), geolocation=()"))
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
    fn skipped_mention_search_is_recognized() {
        use serde_json::json;
        let ran = json!({ "ran": ["mentions.phone"], "skipped": [] });
        assert_eq!(super::mentions_skipped(&ran), None);
        let none = json!({ "ran": [], "skipped": [{ "module": "mentions.phone", "reason": "нет поискового провайдера" },
                                                  { "module": "mentions.telegram", "reason": "нет каналов" }] });
        assert_eq!(super::mentions_skipped(&none).as_deref(), Some("нет поискового провайдера; нет каналов"));
    }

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
        // Значения, похожие на параметры командной строки, не проходят: домен уходит в urx и dnstwist.
        assert!(normalize("domain", "--output=x.y").is_err());
        assert!(normalize("domain", "-x.kz").is_err());
        assert!(normalize("domain", "a..kz").is_err());
        assert_eq!(normalize("domain", "https://user:pw@kaspi-bonus.kz:8443/x").unwrap(), "kaspi-bonus.kz");
        assert_eq!(normalize("domain", "kаspi.kz").unwrap(), "kаspi.kz", "кириллические домены-подделки остаются");
    }

    #[test]
    fn unknown_type_rejected() {
        assert!(normalize("passport", "123").is_err());
        assert!(normalize("other", "   ").is_err());
        assert_eq!(normalize("username", "@Bank_Support").unwrap(), "bank_support");
        assert_eq!(normalize("name", "  иванов   иван-петр ").unwrap(), "Иванов Иван-Петр");
        assert_eq!(normalize("name", "O'BRIEN john").unwrap(), "O'Brien John");
        assert!(normalize("name", "Иванов").is_err());
        assert!(normalize("name", "Иванов 123").is_err());
        assert_eq!(normalize("phone", "+998 90 123-45-67").unwrap(), "+998901234567");
        assert!(normalize("username", "a").is_err());
        assert!(normalize("username", "@ник").is_err());
        assert!(normalize("username", "-start").is_err());
    }
}
