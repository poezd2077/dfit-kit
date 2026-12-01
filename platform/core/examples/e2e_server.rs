//! Изолированное ядро для Playwright. Никогда не использует рабочую базу.
#[tokio::main]
async fn main() {
    let url = std::env::var("TIP_E2E_DATABASE_URL").expect("нужен TIP_E2E_DATABASE_URL (./run.sh e2e)");
    let password = std::env::var("TIP_E2E_PASSWORD").expect("нужен тестовый пароль");
    let schema = format!("e2e_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs());
    let db = tip_core::connect(&url, Some(&schema)).await.unwrap();
    tip_core::init_db(&db).await.unwrap();
    tip_core::create_admin(&db, "e2e-admin", "admin@e2e.test", &password).await.unwrap();
    let state = tip_core::AppState::new(db.clone(), String::new()).with_require_2fa(true);
    let app = tip_core::build_app(state, "frontend/dist");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:18080").await.unwrap();
    axum::serve(listener, app).with_graceful_shutdown(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }).await.unwrap();
    sqlx::query(&format!("DROP SCHEMA \"{schema}\" CASCADE")).execute(&db).await.unwrap();
    db.close().await;
}
