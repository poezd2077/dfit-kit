use std::env;
use std::path::Path;

fn database_url() -> String {
    env::var("TIP_DATABASE_URL").unwrap_or_else(|_| {
        eprintln!("Не задан TIP_DATABASE_URL (например postgres://tip:пароль@127.0.0.1:5433/tip). Запускайте через ./run.sh");
        std::process::exit(2);
    })
}

/// Адрес базы без пароля — для вывода на экран.
fn safe_url(url: &str) -> String {
    match (url.find("://"), url.rfind('@')) {
        (Some(a), Some(b)) if b > a => format!("{}://…@{}", &url[..a], &url[b + 1..]),
        _ => url.to_string(),
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let url = database_url();
    let db = tip_core::connect(&url, None).await.unwrap_or_else(|e| {
        eprintln!("Не удалось подключиться к базе {}: {e}", safe_url(&url));
        std::process::exit(1);
    });
    tip_core::init_db(&db).await.expect("не удалось подготовить таблицы");

    // tip-core migrate — только создать или обновить таблицы и выйти.
    if args.get(1).map(String::as_str) == Some("migrate") {
        println!("Таблицы готовы: {}", safe_url(&url));
        return;
    }

    // tip-core set-password <логин или почта> — новый пароль читается из stdin,
    // чтобы не оставаться в истории команд.
    if args.get(1).map(String::as_str) == Some("set-password") {
        let Some(login) = args.get(2) else {
            eprintln!("Использование: tip-core set-password <логин или почта>  (пароль — со стандартного ввода)");
            std::process::exit(2);
        };
        let mut password = String::new();
        std::io::stdin().read_line(&mut password).expect("не удалось прочитать пароль");
        match tip_core::set_password(&db, login, password.trim_end_matches(['\r', '\n'])).await {
            Ok(name) => println!("Пароль для «{name}» изменён. Все её сессии закрыты."),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let addr = env::var("TIP_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let web_dir = env::var("TIP_WEB").unwrap_or_else(|_| "frontend/dist".into());
    if !Path::new(&web_dir).join("index.html").exists() {
        eprintln!("[warn] в папке «{web_dir}» нет index.html — соберите веб-клиент (./run.sh делает это сам) или задайте TIP_WEB");
    }
    let service_token = env::var("TIP_SERVICE_TOKEN").unwrap_or_default();
    if service_token.is_empty() {
        eprintln!("[warn] TIP_SERVICE_TOKEN не задан — микросервисы не смогут подключиться");
    }
    let admin_email = env::var("TIP_ADMIN_EMAIL").ok().filter(|e| !e.trim().is_empty());
    match &admin_email {
        Some(email) => {
            if tip_core::claim_admin_email(&db, email).await.expect("не удалось записать почту администратора") {
                println!("почта администратора записана существующей учётной записи admin");
            }
        }
        None => eprintln!("[warn] TIP_ADMIN_EMAIL не задан — администратором станет первый зарегистрированный"),
    }
    // За обратным прокси (Caddy) адрес клиента приходит в заголовке X-Forwarded-For.
    let trust_proxy = env::var("TIP_TRUST_PROXY").map(|v| v == "1" || v == "true").unwrap_or(false);
    let state = tip_core::AppState::new(db, service_token).with_admin_email(admin_email).with_trusted_proxy(trust_proxy);
    tokio::spawn(tip_core::health_loop(state.clone()));
    tokio::spawn(tip_core::osint_loop(state.clone()));
    let app = tip_core::build_app(state, &web_dir);
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("порт занят");
    println!("tip-core запущен: http://{addr}  (база: {}, веб: {web_dir})", safe_url(&url));
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!("\nостановка");
        })
        .await
        .expect("ошибка сервера");
}
