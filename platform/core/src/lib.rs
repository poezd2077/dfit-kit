//! Ядро Threat Intelligence Platform: веб-сервер, API /api/v1, пользователи,
//! инциденты, заявки, реестр сервисов и журнал действий.
//! База PostgreSQL принадлежит только ядру.

pub mod report;
pub mod monitoring;
mod report_data;
mod db;
use db::*;
pub use db::{connect, init_db, set_password, create_admin, claim_admin_email, retention_tick, retention_loop};
mod audio;
use audio::*;
mod image_matches;
use image_matches::*;
mod evidence;
use evidence::*;
mod financial;
mod indicators;
use indicators::*;
pub use indicators::{normalize, mask};
mod agent_tools;
use agent_tools::*;
mod assistant;
use assistant::*;
mod services;
use services::*;
pub use services::{health_loop};
mod access;
use access::*;
mod roles;
use roles::*;
mod permissions;
use permissions::*;
mod auth;
use auth::*;
pub use auth::{AuthUser, totp_code, totp_step_now};
mod incidents;
use incidents::*;
mod csv;
use csv::*;
pub use csv::{parse_csv};
mod reports;
use reports::*;
mod notifications;
use notifications::*;
mod requests;
use requests::*;
mod faces;
use faces::*;
mod ocr;
use ocr::*;
mod semantic;
use semantic::*;
mod jobs;
use jobs::*;
pub use jobs::{job_loop, job_tick};
mod schedules;
use schedules::*;
pub use schedules::{schedule_tick,schedule_loop};
mod specialists;
use specialists::*;
mod agent;
use agent::*;
mod evaluation;
use evaluation::*;
mod ai;
use ai::*;
mod admin;
use admin::*;
mod graph_time;
use graph_time::*;
mod dashboard;
use dashboard::*;
mod analyzer;
use analyzer::*;
mod osint;
use osint::*;
pub use osint::{osint_tick, osint_loop};
mod findings;
use findings::*;
mod networks;
use networks::*;
pub use networks::{Analysis};


use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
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
use axum::routing::{delete, get, patch, post, put};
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
const INDICATOR_TYPES: [&str; 12] = ["phone", "domain", "url", "email", "username", "name", "card", "iban", "bitcoin", "ethereum", "tron", "other"];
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
    agent_tool_slots: Arc<tokio::sync::Semaphore>,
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
}

impl AppState {
    pub fn new(db: PgPool, service_token: String) -> Self {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .expect("HTTP-клиент");
        Self {
            agent_tool_slots: Arc::new(tokio::sync::Semaphore::new(2)),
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
        .route("/departments", get(departments).post(create_department))
        .route("/departments/{id}", put(update_department))
        .route("/users/{id}/department", patch(set_department))
        .route("/incidents/{id}/assignment", patch(assign_incident))
        .route("/requests/{id}/assignment", patch(assign_request))
        .route("/roles", get(list_roles).post(create_role))
        .route("/roles/{id}", put(update_role).delete(delete_role))
        .route("/permissions", get(permission_catalog))
        .route("/users/{id}/permissions", get(get_user_permissions).put(set_user_permissions))
        .route("/users", get(list_users))
        .route("/users/{id}", patch(set_role))
        .route("/incidents/{id}/indicators", post(add_indicator))
        .route("/assistant/tools", get(list_agent_tools).post(call_agent_tool))
        .route("/assistant/threads", get(assistant_threads).post(create_assistant_thread))
        .route("/assistant/threads/{id}", get(assistant_messages).delete(delete_assistant_thread))
        .route("/assistant/threads/{id}/messages", post(send_assistant))
        .route("/services", get(list_services).post(register_service))
        .route("/services/{id}", put(update_service).delete(delete_service))
        .route("/services/{id}/logs", get(service_logs))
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
        .route("/incidents/{id}/evidence", get(list_evidence))
        .route("/incidents/{id}/evidence/{eid}/download", get(download_evidence))
        .route("/incidents/{id}/evidence/{eid}/manifest.json", get(evidence_manifest))
        .route("/incidents/{id}/evidence/{eid}/verify", post(verify_evidence))
        .route("/ocr/capabilities", get(ocr_capabilities))
        .route("/incidents/{id}/ocr/apply", post(ocr_apply))
        .route("/jobs", get(list_jobs))
        .route("/jobs/{id}", get(get_job))
        .route("/jobs/{id}/cancel", post(cancel_job))
        .route("/incidents/{id}/images", get(image_status).post(prepare_images))
        .route("/incidents/{id}/evidence/{eid}/image-matches", get(exact_image_matches).post(start_image_search))
        .route("/audio/capabilities", get(audio_capabilities))
        .route("/incidents/{id}/evidence/{eid}/audio", get(list_audio).post(start_audio))
        .route("/incidents/{id}/evidence/{eid}/audio/{tid}", put(review_audio))
        .route("/incidents/{id}/evidence/{eid}/audio/{tid}/apply", post(apply_audio))
        .route("/settings/semantic", get(get_embedding_settings).put(set_embedding_settings))
        .route("/incidents/{id}/similar", get(semantic_status).post(start_semantic))
        .route("/incidents/{id}/similar/index", post(start_semantic_index))
        .route("/settings/jobs", get(get_job_limits).put(set_job_limits))
        .route("/settings/schedules", get(get_schedule_policy).put(set_schedule_policy))
        .route("/schedules", get(list_schedules).post(create_schedule))
        .route("/schedules/{id}", get(get_schedule).put(toggle_schedule).delete(delete_schedule))
        .route("/specialists/plans", get(list_specialists).post(create_specialist))
        .route("/specialists/plans/{pid}", get(get_specialist))
        .route("/specialists/plans/{pid}/run", post(start_specialist))
        .route("/specialists/plans/{pid}/review", post(review_specialist))
        .route("/specialists/plans/{pid}/jobs/{jid}/export/{format}", get(export_specialist))
        .route("/incidents/{id}/agent", get(list_agent).post(create_agent))
        .route("/incidents/{id}/agent/{pid}", get(get_agent))
        .route("/incidents/{id}/agent/{pid}/run", post(start_agent))
        .route("/incidents/{id}/agent/{pid}/decisions", post(decide_agent))
        .route("/settings/ai/evaluation", get(get_evaluation).post(start_evaluation))
        .route("/settings/ai/models", get(get_model_management).post(start_model_action))
        .route("/settings/ai", get(get_ai_settings).put(set_ai_settings))
        .route("/settings/osint/diagnostics", post(osint_diagnostics))
        .route("/settings/osint", get(get_osint_settings).patch(set_osint_settings))
        .route("/extract", post(extract_indicators))
        .route("/graph/timeline", get(graph_timeline))
        .route("/graph", get(graph))
        .route("/networks", get(list_networks))
        .route("/networks/{id}", get(get_network))
        .route("/path", get(find_path))
        .route("/internal/services/register", post(internal_register))
        .route("/internal/collector/config", get(internal_collector_config))
        .route("/internal/findings", post(internal_findings))
        .fallback(api_not_found)
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(10)))
        .route("/incidents/{id}/ai/analyze", post(analyze_complaint)
            .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(130))))
        .layer(RequestBodyLimitLayer::new(MAX_BODY))
        .route("/incidents/{id}/ocr", post(ocr_extract)
            .layer::<_, std::convert::Infallible>(axum::extract::DefaultBodyLimit::max(5 * 1024 * 1024))
            .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(70))))
        .route("/incidents/{id}/faces/detect", post(detect_faces)
            .layer::<_, std::convert::Infallible>(axum::extract::DefaultBodyLimit::max(5 * 1024 * 1024))
            .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(40))))
        .route("/incidents/{id}/faces/redact", post(redact_faces)
            .layer::<_, std::convert::Infallible>(axum::extract::DefaultBodyLimit::max(5 * 1024 * 1024))
            .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(40))))
        .route("/incidents/{id}/evidence/upload", post(upload_evidence)
            .layer::<_, std::convert::Infallible>(axum::extract::DefaultBodyLimit::max(5 * 1024 * 1024))
            .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(20))));
    Router::new()
        .nest("/api/v1", api)
        .fallback_service(ServeDir::new(web_dir))
        .layer(security_header("content-security-policy", CSP))
        .layer(security_header("x-content-type-options", "nosniff"))
        .layer(security_header("x-frame-options", "DENY"))
        .layer(security_header("referrer-policy", "no-referrer"))
        .layer(security_header("permissions-policy", "camera=(), microphone=(), geolocation=()"))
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
