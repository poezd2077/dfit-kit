use std::env;
use std::path::Path;

use rusqlite::Connection;

#[tokio::main]
async fn main() {
    // tip-core set-password <логин или почта> — новый пароль читается из stdin,
    // чтобы не оставаться в истории команд.
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("set-password") {
        let Some(login) = args.get(2) else {
            eprintln!("Использование: tip-core set-password <логин или почта>  (пароль — со стандартного ввода)");
            std::process::exit(2);
        };
        let mut password = String::new();
        std::io::stdin().read_line(&mut password).expect("не удалось прочитать пароль");
        let db_path = env::var("TIP_DB").unwrap_or_else(|_| "data/tip.db".into());
        let conn = Connection::open(&db_path).expect("не удалось открыть базу");
        tip_core::init_db(&conn).expect("не удалось подготовить базу");
        match tip_core::set_password(&conn, login, password.trim_end_matches(['\r', '\n'])) {
            Ok(name) => println!("Пароль для «{name}» изменён (база: {db_path}). Все её сессии закрыты."),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let addr = env::var("TIP_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let db_path = env::var("TIP_DB").unwrap_or_else(|_| "data/tip.db".into());
    let web_dir = env::var("TIP_WEB").unwrap_or_else(|_| "web".into());

    if let Some(dir) = Path::new(&db_path).parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).expect("не удалось создать папку для базы");
        }
    }
    let conn = Connection::open(&db_path).expect("не удалось открыть базу");
    tip_core::init_db(&conn).expect("не удалось создать таблицы");
    if !Path::new(&web_dir).join("index.html").exists() {
        eprintln!("[warn] в папке «{web_dir}» нет index.html — запускайте из корня проекта или задайте TIP_WEB");
    }

    let service_token = env::var("TIP_SERVICE_TOKEN").unwrap_or_default();
    if service_token.is_empty() {
        eprintln!("[warn] TIP_SERVICE_TOKEN не задан — микросервисы не смогут подключиться");
    }
    let admin_email = env::var("TIP_ADMIN_EMAIL").ok().filter(|e| !e.trim().is_empty());
    match &admin_email {
        Some(email) => {
            if tip_core::claim_admin_email(&conn, email).expect("не удалось записать почту администратора") {
                println!("почта администратора записана существующей учётной записи admin");
            }
        }
        None => eprintln!("[warn] TIP_ADMIN_EMAIL не задан — администратором станет первый зарегистрированный"),
    }
    let state = tip_core::AppState::new(conn, service_token).with_admin_email(admin_email);
    tokio::spawn(tip_core::health_loop(state.clone()));
    let app = tip_core::build_app(state, &web_dir);
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("порт занят");
    println!("tip-core запущен: http://{addr}  (база: {db_path}, веб: {web_dir})");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!("\nостановка");
        })
        .await
        .expect("ошибка сервера");
}
