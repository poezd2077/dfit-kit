//! Общая основа микросервисов: запуск, проверка токена ядра, единый формат
//! ошибок, health-check и регистрация в реестре ядра.

use std::env;
use std::sync::OnceLock;
use std::time::Duration;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

static TOKEN: OnceLock<String> = OnceLock::new();
static NAME: OnceLock<&'static str> = OnceLock::new();

/// Ошибка в едином формате платформы.
pub fn error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let body = json!({ "success": false, "error": { "code": code, "message": message.into() } });
    (status, Json(body)).into_response()
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn require_token(req: Request, next: Next) -> Response {
    let sent = req.headers().get("x-service-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    match TOKEN.get() {
        Some(t) if same(sent, t) => next.run(req).await,
        _ => error(StatusCode::UNAUTHORIZED, "unauthorized", "Нужен токен ядра"),
    }
}

async fn health() -> Response {
    Json(json!({ "success": true, "service": NAME.get().copied().unwrap_or("") })).into_response()
}

async fn not_found() -> Response {
    error(StatusCode::NOT_FOUND, "not_found", "Маршрут API: не найдено")
}

/// Собирает приложение сервиса: маршруты `api` закрыты токеном, `/health` открыт.
pub fn app(name: &'static str, token: String, api: Router) -> Router {
    let _ = NAME.set(name);
    let _ = TOKEN.set(token);
    let api = api
        .layer(middleware::from_fn(require_token))
        .route("/health", get(health))
        .fallback(not_found);
    Router::new()
        .nest("/api/v1", api)
        // Ядро присылает сервисам данные целиком (у них нет своей базы), поэтому лимит большой.
        .layer(RequestBodyLimitLayer::new(32 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(30)))
}

async fn register_loop(name: &'static str, own_url: String, core_url: String, token: String) {
    let http = reqwest::Client::builder().timeout(Duration::from_secs(2)).build().unwrap();
    let body = json!({ "name": name, "url": own_url, "api_version": "v1" });
    let mut registered = false;
    loop {
        let res = http
            .post(format!("{core_url}/api/v1/internal/services/register"))
            .header("x-service-token", &token)
            .json(&body)
            .send()
            .await;
        let ok = matches!(&res, Ok(r) if r.status().is_success());
        if ok && !registered {
            println!("{name}: зарегистрирован в ядре {core_url}");
        } else if !ok && registered {
            println!("{name}: ядро недоступно, жду");
        }
        registered = ok;
        // Повторяем и после успеха: ядро могло перезапуститься.
        tokio::time::sleep(Duration::from_secs(if ok { 30 } else { 3 })).await;
    }
}

/// Запускает сервис: слушает порт и регистрируется в ядре.
pub async fn serve(name: &'static str, default_addr: &str, api: Router) {
    let token = env::var("TIP_SERVICE_TOKEN").unwrap_or_default();
    if token.is_empty() {
        eprintln!("{name}: не задан TIP_SERVICE_TOKEN (общий токен ядра и сервисов)");
        std::process::exit(2);
    }
    let addr = env::var("SERVICE_ADDR").unwrap_or_else(|_| default_addr.into());
    let core_url = env::var("TIP_CORE_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("порт занят");
    println!("{name} запущен: http://{addr}");
    // Адрес, по которому ядро достучится до сервиса. В контейнере он отличается
    // от адреса, который сервис слушает (0.0.0.0), поэтому задаётся отдельно.
    let own_url = env::var("SERVICE_URL").unwrap_or_else(|_| format!("http://{addr}"));
    tokio::spawn(register_loop(name, own_url, core_url, token.clone()));
    axum::serve(listener, app(name, token, api))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("ошибка сервера");
}
