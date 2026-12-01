//! Проверка HTTP-состояния без подключения к базе и без запуска сервисов.
use std::time::Duration;
use serde_json::Value;

pub async fn check_health(targets: &[(String, String)]) -> Vec<String> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none()).build().expect("HTTP-клиент проверки");
    let mut failures = Vec::new();
    for (name, url) in targets {
        let healthy = match client.get(format!("{}/api/v1/health", url.trim_end_matches('/'))).send().await {
            Ok(r) if r.status().is_success() => r.json::<Value>().await.ok().is_some_and(|v| v["success"] == true),
            _ => false,
        };
        if healthy { println!("OK: {name}"); }
        else { failures.push(format!("ОШИБКА: {name} не отвечает на /api/v1/health")); }
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn health_requires_successful_http_and_json() {
        use axum::{Router, routing::get, Json, http::StatusCode};
        let app = Router::new()
            .route("/good/api/v1/health", get(|| async { Json(serde_json::json!({"success":true})) }))
            .route("/bad/api/v1/health", get(|| async { Json(serde_json::json!({"success":false})) }))
            .route("/html/api/v1/health", get(|| async { "<html>не API</html>" }))
            .route("/error/api/v1/health", get(|| async { StatusCode::SERVICE_UNAVAILABLE }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async { axum::serve(listener, app).await.unwrap() });
        let targets = ["good", "bad", "html", "error"].map(|n| (n.to_string(), format!("{url}/{n}")));
        let errors = check_health(&targets).await;
        assert_eq!(errors.len(), 3);
        assert!(errors.iter().any(|e| e.contains("bad")));
        server.abort();
        assert_eq!(check_health(&[("offline".into(), url)]).await.len(), 1);
    }
}
