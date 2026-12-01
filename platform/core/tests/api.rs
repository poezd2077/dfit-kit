use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

/// Каждый тест получает свою схему в тестовой базе PostgreSQL, поэтому тесты
/// не мешают друг другу. Адрес базы — в TIP_TEST_DATABASE_URL (его задаёт ./run.sh test).
async fn state() -> tip_core::AppState {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let url = std::env::var("TIP_TEST_DATABASE_URL")
        .expect("нужен TIP_TEST_DATABASE_URL — запускайте тесты через ./run.sh test");
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let schema = format!("t{}_{}", std::process::id(), n);
    let db = tip_core::connect(&url, Some(&schema)).await.expect("нет связи с тестовой базой");
    tip_core::init_db(&db).await.expect("не удалось создать таблицы");
    // В тестах первый зарегистрированный — администратор (как в демо-режиме).
    tip_core::AppState::new(db, "test-token".into()).with_admin_signup(true)
}

async fn app() -> Router {
    tip_core::build_app(state().await, "frontend/dist")
}

async fn call(app: &Router, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn signup(app: &Router, name: &str) -> String {
    let creds = json!({ "username": name, "password": "test-password-1" });
    let reg = json!({ "username": name, "email": format!("{name}@tip.test"), "password": "test-password-1" });
    let (s, _) = call(app, "POST", "/api/v1/auth/register", None, Some(reg)).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, v) = call(app, "POST", "/api/v1/auth/login", None, Some(creds)).await;
    assert_eq!(s, StatusCode::OK);
    v["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn first_user_is_admin_then_plain_user() {
    let app = app().await;
    let admin = signup(&app, "admin").await;
    let analyst = signup(&app, "analyst").await;
    let (_, v) = call(&app, "GET", "/api/v1/me", Some(&admin), None).await;
    assert_eq!(v["user"]["role"], "admin");
    let (_, v) = call(&app, "GET", "/api/v1/me", Some(&analyst), None).await;
    assert_eq!(v["user"]["role"], "user");

    let (s, v) = call(&app, "GET", "/api/v1/audit", Some(&analyst), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "forbidden");
    let (s, _) = call(&app, "GET", "/api/v1/audit", Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn auth_is_required_and_errors_are_uniform() {
    let app = app().await;
    let (s, v) = call(&app, "GET", "/api/v1/incidents", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["success"], false);
    assert_eq!(v["error"]["code"], "unauthorized");

    let (s, v) = call(&app, "GET", "/api/v1/nope", None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v["error"]["code"], "not_found");

    signup(&app, "user1").await;
    let dup = json!({ "username": "user1", "email": "other@tip.test", "password": "test-password-1" });
    let (s, _) = call(&app, "POST", "/api/v1/auth/register", None, Some(dup)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let bad = json!({ "username": "user1", "password": "wrong-password" });
    let (s, _) = call(&app, "POST", "/api/v1/auth/login", None, Some(bad)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn incidents_sharing_an_indicator_are_linked() {
    let app = app().await;
    let t = signup(&app, "admin").await;
    let a = json!({ "title": "Звонок из «банка»", "indicators": [
        { "type": "phone", "value": "8 777 123 45 67" },
        { "type": "domain", "value": "https://www.example.kz/pay" } ] });
    let (s, v) = call(&app, "POST", "/api/v1/incidents", Some(&t), Some(a)).await;
    assert_eq!(s, StatusCode::CREATED);
    let first = v["incident_id"].as_i64().unwrap();

    let b = json!({ "title": "Фишинговая ссылка", "indicators": [
        { "type": "phone", "value": "+7 (777) 123-45-67" } ] });
    let (_, v) = call(&app, "POST", "/api/v1/incidents", Some(&t), Some(b)).await;
    let second = v["incident_id"].as_i64().unwrap();

    let (s, v) = call(&app, "GET", &format!("/api/v1/incidents/{second}"), Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["matches"][0]["incident_id"], first);
    assert_eq!(v["matches"][0]["shared"][0]["value"], "+77771234567");

    let (_, v) = call(&app, "GET", "/api/v1/incidents", Some(&t), None).await;
    assert_eq!(v["incidents"].as_array().unwrap().len(), 2);
    assert_eq!(v["incidents"][0]["match_count"], 1);

    let bad = json!({ "title": "x", "indicators": [{ "type": "phone", "value": "12" }] });
    let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&t), Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v) = call(&app, "GET", "/api/v1/incidents", Some(&t), None).await;
    assert_eq!(v["incidents"].as_array().unwrap().len(), 2, "неудачное создание не должно оставлять инцидент");

    let (s, _) = call(&app, "PATCH", &format!("/api/v1/incidents/{first}"), Some(&t), Some(json!({"status":"closed"}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, "GET", "/api/v1/incidents/999", Some(&t), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn logout_kills_the_session() {
    let app = app().await;
    let t = signup(&app, "admin").await;
    let (s, _) = call(&app, "POST", "/api/v1/auth/logout", Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, "GET", "/api/v1/me", Some(&t), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// Заглушка Search Service на случайном порту: всегда отвечает одной связью.
async fn fake_search_service() -> String {
    let reply = json!({ "success": true, "incident_id": 2, "matches": [
        { "incident_id": 1, "confidence": 0.8,
          "shared": [{ "type": "domain", "value": "examp1e.kz", "matched": "example.kz", "reason": "similar_domain" }] } ] });
    let stub = Router::new().route(
        "/api/v1/search/matches",
        axum::routing::post(move |headers: axum::http::HeaderMap| async move {
            assert_eq!(headers["x-service-token"], "test-token", "ядро должно слать токен");
            axum::Json(reply)
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, stub).await.unwrap() });
    url
}

async fn register_service(app: &Router, token: &str, url: &str) -> StatusCode {
    let body = json!({ "name": "search-service", "url": url, "api_version": "v1" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/internal/services/register")
        .header("content-type", "application/json")
        .header("x-service-token", token)
        .body(Body::from(body.to_string()))
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn core_uses_search_service_and_falls_back_without_it() {
    let app = app().await;
    let t = signup(&app, "admin").await;
    for (title, domain) in [("Первый", "examp1e.kz"), ("Второй", "example.kz")] {
        let body = json!({ "title": title, "indicators": [{ "type": "domain", "value": domain }] });
        let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&t), Some(body)).await;
        assert_eq!(s, StatusCode::CREATED);
    }

    // Сервиса нет: ядро ищет само и похожий домен не видит.
    let (_, v) = call(&app, "GET", "/api/v1/incidents/2", Some(&t), None).await;
    assert_eq!(v["matches_source"], "core");
    assert_eq!(v["matches"].as_array().unwrap().len(), 0);

    // Чужой токен не пускают в реестр.
    let url = fake_search_service().await;
    assert_eq!(register_service(&app, "wrong", &url).await, StatusCode::UNAUTHORIZED);
    assert_eq!(register_service(&app, "test-token", &url).await, StatusCode::OK);

    let (_, v) = call(&app, "GET", "/api/v1/incidents/2", Some(&t), None).await;
    assert_eq!(v["matches_source"], "search-service");
    assert_eq!(v["matches"][0]["incident_id"], 1);
    assert_eq!(v["matches"][0]["title"], "Первый");
    assert_eq!(v["matches"][0]["confidence"], 0.8);
    assert_eq!(v["matches"][0]["shared"][0]["reason"], "similar_domain");

    // Сервис зарегистрирован, но по адресу никого нет: ядро снова ищет само.
    assert_eq!(register_service(&app, "test-token", "http://127.0.0.1:9").await, StatusCode::OK);
    let (s, v) = call(&app, "GET", "/api/v1/incidents/2", Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["matches_source"], "core");
}

#[tokio::test]
async fn dashboard_search_indicator_page_and_graph() {
    let app = app().await;
    let t = signup(&app, "admin").await;
    for (title, inds) in [
        ("Звонок из банка", json!([{ "type": "phone", "value": "8 777 123 45 67" }, { "type": "domain", "value": "example.kz" }])),
        ("СМС с оплатой", json!([{ "type": "phone", "value": "+77771234567" }])),
        ("Отдельный случай", json!([{ "type": "email", "value": "Fraud@Mail.kz" }])),
    ] {
        let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&t), Some(json!({ "title": title, "indicators": inds }))).await;
        assert_eq!(s, StatusCode::CREATED);
    }

    let (_, v) = call(&app, "GET", "/api/v1/stats", Some(&t), None).await;
    assert_eq!((v["incidents"].as_i64(), v["indicators"].as_i64(), v["links"].as_i64()), (Some(3), Some(3), Some(1)));
    assert_eq!(v["by_type"], json!([{ "type": "domain", "count": 1 }, { "type": "email", "count": 1 }, { "type": "phone", "count": 1 }]));
    assert_eq!(v["top_indicators"], json!([{ "type": "phone", "value": "+77771234567", "incidents": 2 }]));

    // Поиск: кириллица без учёта регистра, телефон в любом формате, номер инцидента.
    let (_, v) = call(&app, "GET", "/api/v1/search?q=%D0%B7%D0%B2%D0%BE%D0%BD%D0%BE%D0%BA", Some(&t), None).await;
    assert_eq!(v["incidents"][0]["id"], 1);
    let (_, v) = call(&app, "GET", "/api/v1/search?q=777%20123", Some(&t), None).await;
    assert_eq!(v["indicators"][0]["value"], "+77771234567");
    assert_eq!(v["indicators"][0]["incidents"], 2);
    let (_, v) = call(&app, "GET", "/api/v1/search?q=%233", Some(&t), None).await;
    assert_eq!(v["incidents"][0]["title"], "Отдельный случай");

    let (s, v) = call(&app, "GET", "/api/v1/indicator?type=phone&value=%2B77771234567", Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["incidents"].as_array().unwrap().len(), 2);
    assert_eq!(v["related"][0]["value"], "example.kz");
    let (s, _) = call(&app, "GET", "/api/v1/indicator?type=phone&value=nope", Some(&t), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (_, v) = call(&app, "GET", "/api/v1/graph", Some(&t), None).await;
    assert_eq!(v["nodes"].as_array().unwrap().len(), 6);
    assert_eq!(v["edges"].as_array().unwrap().len(), 4);
    let phone = v["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "x:phone:+77771234567").unwrap();
    assert_eq!(phone["degree"], 2);

    let (s, _) = call(&app, "GET", "/api/v1/graph", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// Админ, следователь и обычный пользователь в одной базе.
async fn three_roles(app: &Router) -> (String, String, String) {
    let admin = signup(app, "admin").await;
    let inv = signup(app, "sledovatel").await;
    let citizen = signup(app, "citizen").await;
    let (s, _) = call(app, "PATCH", "/api/v1/users/2", Some(&admin), Some(json!({ "role": "investigator" }))).await;
    assert_eq!(s, StatusCode::OK);
    (admin, inv, citizen)
}

#[tokio::test]
async fn plain_user_can_only_view_and_submit_requests() {
    let app = app().await;
    let (admin, _inv, citizen) = three_roles(&app).await;
    let inc = json!({ "title": "Инцидент", "indicators": [{ "type": "phone", "value": "+77001112233" }] });
    let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&admin), Some(inc.clone())).await;
    assert_eq!(s, StatusCode::CREATED);

    // Смотреть можно.
    for path in ["/api/v1/incidents", "/api/v1/incidents/1", "/api/v1/stats"] {
        let (s, _) = call(&app, "GET", path, Some(&citizen), None).await;
        assert_eq!(s, StatusCode::OK, "{path}");
    }
    // Менять нельзя.
    let denied = [
        ("POST", "/api/v1/incidents", Some(inc)),
        ("PATCH", "/api/v1/incidents/1", Some(json!({ "status": "closed" }))),
        ("POST", "/api/v1/incidents/1/indicators", Some(json!({ "type": "phone", "value": "+77009998877" }))),
        ("DELETE", "/api/v1/incidents/1/indicators/1", None),
        ("DELETE", "/api/v1/incidents/1", None),
        ("GET", "/api/v1/services", None),
        // Граф, поиск, страницы индикаторов и сети раскрывают чужие номера и адреса.
        ("GET", "/api/v1/graph", None),
        ("GET", "/api/v1/search?q=7700", None),
        ("GET", "/api/v1/indicator?type=phone&value=%2B77001112233", None),
        ("GET", "/api/v1/networks", None),
        ("GET", "/api/v1/path?from=i:1&to=i:1", None),
        ("GET", "/api/v1/users", None),
        ("GET", "/api/v1/audit", None),
        ("PATCH", "/api/v1/users/3", Some(json!({ "role": "admin" }))),
    ];
    for (method, path, body) in denied {
        let (s, v) = call(&app, method, path, Some(&citizen), body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(v["error"]["code"], "forbidden");
    }
    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&citizen), None).await;
    assert_eq!(v["incident"]["status"], "open");

    // Заявку подать можно, чужие заявки не видны, принять свою нельзя.
    let req = json!({ "title": "Мне звонили", "description": "Просили код", "indicators": [{ "type": "phone", "value": "8 700 111 22 33" }] });
    let (s, v) = call(&app, "POST", "/api/v1/requests", Some(&citizen), Some(req)).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(v["request_id"], 1);
    let (s, _) = call(&app, "POST", "/api/v1/requests", Some(&admin), Some(json!({ "title": "Заявка админа" }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, v) = call(&app, "GET", "/api/v1/requests", Some(&citizen), None).await;
    assert_eq!(v["requests"].as_array().unwrap().len(), 1);
    assert_eq!(v["requests"][0]["indicators"][0]["value"], "+77001112233");
    let (s, _) = call(&app, "POST", "/api/v1/requests/1/accept", Some(&citizen), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let bad = json!({ "title": "x", "indicators": [{ "type": "phone", "value": "12" }] });
    let (s, _) = call(&app, "POST", "/api/v1/requests", Some(&citizen), Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn investigator_runs_incidents_and_reviews_requests() {
    let app = app().await;
    let (admin, inv, citizen) = three_roles(&app).await;
    let (_, v) = call(&app, "GET", "/api/v1/me", Some(&inv), None).await;
    assert_eq!(v["user"]["role"], "investigator");

    for title in ["Первая заявка", "Вторая заявка"] {
        let req = json!({ "title": title, "indicators": [{ "type": "domain", "value": "Fraud-Site.test" }] });
        let (s, _) = call(&app, "POST", "/api/v1/requests", Some(&citizen), Some(req)).await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let (_, v) = call(&app, "GET", "/api/v1/stats", Some(&inv), None).await;
    assert_eq!(v["pending_requests"], 2);

    // Принятая заявка становится инцидентом с индикаторами; второй раз принять нельзя.
    let (s, v) = call(&app, "POST", "/api/v1/requests/1/accept", Some(&inv), None).await;
    assert_eq!(s, StatusCode::OK);
    let incident = v["incident_id"].as_i64().unwrap();
    let (_, v) = call(&app, "GET", &format!("/api/v1/incidents/{incident}"), Some(&inv), None).await;
    assert_eq!(v["incident"]["title"], "Первая заявка");
    assert_eq!(v["incident"]["request_id"], 1);
    assert_eq!(v["indicators"][0]["value"], "fraud-site.test");
    let (s, _) = call(&app, "POST", "/api/v1/requests/1/accept", Some(&inv), None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(&app, "POST", "/api/v1/requests/1/reject", Some(&inv), Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, _) = call(&app, "POST", "/api/v1/requests/2/reject", Some(&inv), Some(json!({ "comment": "Мало данных" }))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "GET", "/api/v1/requests", Some(&citizen), None).await;
    let by_id = |id: i64| v["requests"].as_array().unwrap().iter().find(|r| r["id"] == id).unwrap().clone();
    assert_eq!((by_id(1)["status"].clone(), by_id(1)["incident_id"].clone()), (json!("accepted"), json!(incident)));
    assert_eq!((by_id(2)["status"].clone(), by_id(2)["comment"].clone()), (json!("rejected"), json!("Мало данных")));
    assert_eq!(by_id(2)["reviewer"], "sledovatel");
    let (s, _) = call(&app, "POST", "/api/v1/requests/99/accept", Some(&inv), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Следователь создаёт и правит инциденты.
    let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(json!({ "title": "Свой" }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let patch = json!({ "title": "Новое название", "description": "Уточнено", "status": "closed" });
    let (s, _) = call(&app, "PATCH", &format!("/api/v1/incidents/{incident}"), Some(&inv), Some(patch)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, "PATCH", &format!("/api/v1/incidents/{incident}"), Some(&inv), Some(json!({ "title": "  " }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v) = call(&app, "GET", &format!("/api/v1/incidents/{incident}"), Some(&inv), None).await;
    assert_eq!(v["incident"]["title"], "Новое название");
    assert_eq!(v["incident"]["description"], "Уточнено");
    assert_eq!(v["incident"]["status"], "closed");
    let ind = v["indicators"][0]["id"].as_i64().unwrap();
    let (s, _) = call(&app, "DELETE", &format!("/api/v1/incidents/{incident}/indicators/{ind}"), Some(&inv), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "GET", &format!("/api/v1/incidents/{incident}"), Some(&inv), None).await;
    assert_eq!(v["indicators"].as_array().unwrap().len(), 0);

    // Сервисы, пользователи и удаление инцидентов — только админ.
    for (method, path) in [("GET", "/api/v1/services"), ("GET", "/api/v1/users"), ("DELETE", "/api/v1/incidents/1")] {
        let (s, _) = call(&app, method, path, Some(&inv), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path}");
    }
    let (s, _) = call(&app, "DELETE", &format!("/api/v1/incidents/{incident}"), Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, "GET", &format!("/api/v1/incidents/{incident}"), Some(&admin), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, "GET", "/api/v1/services", Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);

    // Админ не может поменять роль себе и выдать несуществующую.
    let (s, _) = call(&app, "PATCH", "/api/v1/users/1", Some(&admin), Some(json!({ "role": "user" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "PATCH", "/api/v1/users/3", Some(&admin), Some(json!({ "role": "boss" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v) = call(&app, "GET", "/api/v1/users", Some(&admin), None).await;
    let roles: Vec<&str> = v["users"].as_array().unwrap().iter().map(|u| u["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["admin", "investigator", "user"]);
}

#[tokio::test]
async fn admin_is_chosen_by_configured_email() {
    let app = tip_core::build_app(state().await.with_admin_email(Some("Boss@Tip.Test ".into())), "frontend/dist");

    // Первый зарегистрированный с другой почтой — обычный пользователь.
    let first = signup(&app, "early").await;
    let (_, v) = call(&app, "GET", "/api/v1/me", Some(&first), None).await;
    assert_eq!(v["user"]["role"], "user");

    let reg = json!({ "username": "owner", "email": "BOSS@tip.test", "password": "test-password-1" });
    let (s, v) = call(&app, "POST", "/api/v1/auth/register", None, Some(reg)).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(v["user"]["role"], "admin");
    // Вторую учётную запись на ту же почту завести нельзя.
    let again = json!({ "username": "impostor", "email": "boss@tip.test", "password": "test-password-1" });
    let (s, _) = call(&app, "POST", "/api/v1/auth/register", None, Some(again)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(&app, "POST", "/api/v1/auth/register", None, Some(json!({ "username": "nomail", "email": "not-an-email", "password": "test-password-1" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Войти можно и по почте.
    let (s, v) = call(&app, "POST", "/api/v1/auth/login", None, Some(json!({ "username": "Boss@tip.test", "password": "test-password-1" }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["user"]["username"], "owner");
}

#[tokio::test]
async fn password_reset_changes_login_and_closes_sessions() {
    let url = std::env::var("TIP_TEST_DATABASE_URL").unwrap();
    let schema = format!("pw{}", std::process::id());
    let db = tip_core::connect(&url, Some(&schema)).await.unwrap();
    tip_core::init_db(&db).await.unwrap();
    let app = tip_core::build_app(tip_core::AppState::new(db.clone(), "test-token".into()).with_admin_signup(true), "frontend/dist");
    let old_token = signup(&app, "owner").await;

    assert!(tip_core::set_password(&db, "nobody", "new-password-1").await.is_err());
    assert!(tip_core::set_password(&db, "owner", "short").await.is_err());
    assert_eq!(tip_core::set_password(&db, "OWNER@tip.test", "new-password-1").await.unwrap(), "owner");

    // Старая сессия закрыта, старый пароль не подходит, новый подходит.
    let (s, _) = call(&app, "GET", "/api/v1/me", Some(&old_token), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, "POST", "/api/v1/auth/login", None, Some(json!({ "username": "owner", "password": "test-password-1" }))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, "POST", "/api/v1/auth/login", None, Some(json!({ "username": "owner", "password": "new-password-1" }))).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn admin_email_is_claimed_by_the_only_admin_without_email() {
    let url = std::env::var("TIP_TEST_DATABASE_URL").unwrap();
    let schema = format!("claim{}", std::process::id());
    let db = tip_core::connect(&url, Some(&schema)).await.unwrap();
    tip_core::init_db(&db).await.unwrap();
    tip_core::init_db(&db).await.unwrap(); // повторный запуск миграций ничего не ломает
    sqlx::query("INSERT INTO users (username, password_hash, role) VALUES ('owner', 'x', 'admin')")
        .execute(&db)
        .await
        .unwrap();
    assert!(tip_core::claim_admin_email(&db, "Boss@Tip.Test").await.unwrap());
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE username = 'owner'").fetch_one(&db).await.unwrap();
    assert_eq!(email, "boss@tip.test");
    assert!(!tip_core::claim_admin_email(&db, "boss@tip.test").await.unwrap());
}

/// Заглушка Graph Engine: делит четыре инцидента на две сети и отдаёт готовый путь.
async fn fake_graph_service() -> String {
    let analyze = json!({ "success": true, "clusters": [
        { "id": 1, "incidents": [1, 2], "indicators": [
            { "type": "phone", "value": "+77001110001", "degree": 2, "betweenness": 0.4, "bridge": false } ] },
        { "id": 3, "incidents": [3, 4], "indicators": [
            { "type": "email", "value": "bridge@ring.test", "degree": 2, "betweenness": 1.0, "bridge": true },
            { "type": "domain", "value": "ring-b.test", "degree": 2, "betweenness": 0.4, "bridge": false } ] },
        { "id": 5, "incidents": [5], "indicators": [] } ],
        "bridges": [{ "type": "email", "value": "bridge@ring.test", "networks": [1, 3], "degree": 2 }] });
    let path = json!({ "success": true, "path": ["i:1", "x:phone:+77001110001", "i:2"] });
    let stub = Router::new()
        .route("/api/v1/graph/analyze", axum::routing::post(move || async move { axum::Json(analyze) }))
        .route("/api/v1/graph/path", axum::routing::post(move || async move { axum::Json(path) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, stub).await.unwrap() });
    url
}

async fn register_named(app: &Router, name: &str, url: &str) -> StatusCode {
    let body = json!({ "name": name, "url": url, "api_version": "v1" });
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/internal/services/register")
        .header("content-type", "application/json")
        .header("x-service-token", "test-token")
        .body(Body::from(body.to_string()))
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn networks_and_paths_with_and_without_graph_engine() {
    let app = app().await;
    let t = signup(&app, "admin").await;
    // Две пары инцидентов, между парами общий адрес почты; пятый инцидент ни с чем не связан.
    for (title, inds) in [
        ("Звонок из банка", json!([{ "type": "phone", "value": "+77001110001" }])),
        ("Звонок из банка", json!([{ "type": "phone", "value": "+77001110001" }, { "type": "email", "value": "bridge@ring.test" }])),
        ("Ссылка на оплату", json!([{ "type": "domain", "value": "ring-b.test" }, { "type": "email", "value": "bridge@ring.test" }])),
        ("Заявка: ссылка на оплату", json!([{ "type": "domain", "value": "ring-b.test" }])),
        ("Одиночный случай", json!([{ "type": "phone", "value": "+77009990000" }])),
    ] {
        let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&t), Some(json!({ "title": title, "indicators": inds }))).await;
        assert_eq!(s, StatusCode::CREATED);
    }

    // Без Graph Engine ядро считает сетью всё, что связано: четыре инцидента в одной сети.
    let (s, v) = call(&app, "GET", "/api/v1/networks", Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["source"], "core");
    assert_eq!(v["networks"].as_array().unwrap().len(), 1);
    assert_eq!((v["networks"][0]["id"].clone(), v["networks"][0]["incidents"].clone()), (json!(1), json!(4)));
    assert_eq!(v["singles"], 1);
    let (_, v) = call(&app, "GET", "/api/v1/incidents/2", Some(&t), None).await;
    assert_eq!(v["network"], json!({ "id": 1, "incidents": 4 }));
    let (_, v) = call(&app, "GET", "/api/v1/incidents/5", Some(&t), None).await;
    assert_eq!(v["network"], Value::Null);

    // Путь ядро тоже находит само: 1 → телефон → 2 → почта → 3 → домен → 4.
    let (s, v) = call(&app, "GET", "/api/v1/path?from=i:1&to=i:4", Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["source"], "core");
    let ids: Vec<&str> = v["path"].as_array().unwrap().iter().map(|n| n["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["i:1", "x:phone:+77001110001", "i:2", "x:email:bridge@ring.test", "i:3", "x:domain:ring-b.test", "i:4"]);
    assert_eq!(v["path"][2]["label"], "Звонок из банка");
    let (_, v) = call(&app, "GET", "/api/v1/path?from=i:1&to=i:5", Some(&t), None).await;
    assert_eq!(v["path"], Value::Null);
    let (s, _) = call(&app, "GET", "/api/v1/path?from=i:1&to=i:777", Some(&t), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // С Graph Engine: сети берутся из его ответа, названия и статусы добавляет ядро.
    let url = fake_graph_service().await;
    assert_eq!(register_named(&app, "graph-service", &url).await, StatusCode::OK);
    let (_, v) = call(&app, "GET", "/api/v1/networks", Some(&t), None).await;
    assert_eq!(v["source"], "graph-service");
    let nets = v["networks"].as_array().unwrap();
    assert_eq!(nets.len(), 2, "сеть из одного инцидента в список не попадает");
    assert_eq!(nets[0]["title"], "Звонок из банка");
    assert_eq!(nets[1]["title"], "Ссылка на оплату", "приставка «Заявка:» в названии сети не учитывается");
    assert_eq!(nets[1]["key"]["value"], "bridge@ring.test");
    assert_eq!(nets[1]["bridges"], 1);
    assert_eq!(v["bridges"][0]["networks"], json!([1, 3]));

    let (s, v) = call(&app, "GET", "/api/v1/networks/3", Some(&t), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["network"]["incidents"], 2);
    assert_eq!(v["incidents"].as_array().unwrap().len(), 2);
    assert_eq!(v["graph"]["nodes"].as_array().unwrap().len(), 4);
    assert_eq!(v["graph"]["edges"].as_array().unwrap().len(), 3);
    let (s, _) = call(&app, "GET", "/api/v1/networks/5", Some(&t), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (_, v) = call(&app, "GET", "/api/v1/graph", Some(&t), None).await;
    assert_eq!(v["networks_source"], "graph-service");
    let node = v["nodes"].as_array().unwrap().iter().find(|n| n["id"] == "i:4").unwrap();
    assert_eq!(node["network"], 3);
    let (_, v) = call(&app, "GET", "/api/v1/path?from=i:1&to=i:2", Some(&t), None).await;
    assert_eq!(v["source"], "graph-service");
    assert_eq!(v["path"].as_array().unwrap().len(), 3);

    // Новый индикатор сбрасывает сохранённый разбор; сервис пропал — ядро снова считает само.
    assert_eq!(register_named(&app, "graph-service", "http://127.0.0.1:9").await, StatusCode::OK);
    let (s, _) = call(&app, "POST", "/api/v1/incidents/5/indicators", Some(&t), Some(json!({ "type": "domain", "value": "ring-b.test" }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, v) = call(&app, "GET", "/api/v1/networks", Some(&t), None).await;
    assert_eq!(v["source"], "core");
    assert_eq!(v["networks"][0]["incidents"], 5);
}

/// Запрос с произвольным телом; возвращает статус, тип содержимого и сырые байты ответа.
async fn call_raw(app: &Router, method: &str, path: &str, token: &str, content_type: &str, body: String) -> (StatusCode, String, Vec<u8>) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", content_type)
        .body(Body::from(body))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let kind = res.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, kind, bytes)
}

#[tokio::test]
async fn case_fields_timeline_comments_and_notifications() {
    let app = app().await;
    let (admin, inv, citizen) = three_roles(&app).await;
    let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(json!({ "title": "Дело" }))).await;
    assert_eq!(s, StatusCode::CREATED);

    // Админ назначает следователя, ставит приоритет, срок и теги одним запросом.
    let patch = json!({ "priority": "high", "tags": [" Банк ", "#звонок", "банк"], "due_date": "2026-12-31", "assignee_id": 2 });
    let (s, _) = call(&app, "PATCH", "/api/v1/incidents/1", Some(&admin), Some(patch)).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&inv), None).await;
    assert_eq!(v["incident"]["priority"], "high");
    assert_eq!(v["incident"]["tags"], json!(["банк", "звонок"]), "теги чистятся и не повторяются");
    assert_eq!(v["incident"]["due_date"], "2026-12-31");
    assert_eq!(v["incident"]["assignee"], json!({ "id": 2, "username": "sledovatel" }));
    let kinds: Vec<&str> = v["timeline"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["created", "priority", "tags", "due_date", "assignee"]);
    let (_, v) = call(&app, "GET", "/api/v1/incidents", Some(&citizen), None).await;
    assert_eq!((v["incidents"][0]["priority"].clone(), v["incidents"][0]["assignee"].clone()), (json!("high"), json!("sledovatel")));

    // Неверные значения отклоняются, назначить обычного пользователя нельзя.
    for bad in [json!({ "priority": "urgent" }), json!({ "due_date": "31.12.2026" }), json!({ "assignee_id": 3 }), json!({ "assignee_id": 99 })] {
        let (s, _) = call(&app, "PATCH", "/api/v1/incidents/1", Some(&admin), Some(bad.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, _) = call(&app, "PATCH", "/api/v1/incidents/1", Some(&citizen), Some(json!({ "priority": "low" }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Комментарий: только следователь и админ; тот, кто ведёт инцидент, получает уведомление.
    let (s, _) = call(&app, "POST", "/api/v1/incidents/1/comments", Some(&citizen), Some(json!({ "body": "я тоже" }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "POST", "/api/v1/incidents/1/comments", Some(&admin), Some(json!({ "body": "  " }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "POST", "/api/v1/incidents/1/comments", Some(&admin), Some(json!({ "body": "Проверьте номер" }))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&inv), None).await;
    let last = v["timeline"].as_array().unwrap().last().unwrap().clone();
    assert_eq!((last["kind"].clone(), last["body"].clone(), last["user"].clone()), (json!("comment"), json!("Проверьте номер"), json!("admin")));

    let (_, v) = call(&app, "GET", "/api/v1/notifications", Some(&inv), None).await;
    assert_eq!(v["unread"], 2);
    assert_eq!(v["items"][0]["text"], "admin оставил комментарий к инциденту #1");
    assert_eq!(v["items"][1]["text"], "Вам назначен инцидент #1");
    assert_eq!(v["items"][1]["incident_id"], 1);
    // Свои действия уведомлений не создают; чужие уведомления не видны.
    let (_, v) = call(&app, "GET", "/api/v1/notifications", Some(&admin), None).await;
    assert_eq!(v["unread"], 0);
    let (s, _) = call(&app, "POST", "/api/v1/notifications/read", Some(&inv), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "GET", "/api/v1/notifications", Some(&inv), None).await;
    assert_eq!((v["unread"].clone(), v["items"].as_array().unwrap().len()), (json!(0), 2));

    // Снять назначение и срок можно, прислав null.
    let (s, _) = call(&app, "PATCH", "/api/v1/incidents/1", Some(&inv), Some(json!({ "assignee_id": null, "due_date": null }))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&inv), None).await;
    assert_eq!((v["incident"]["assignee"].clone(), v["incident"]["due_date"].clone()), (Value::Null, Value::Null));

    // Автор заявки узнаёт, что с ней стало.
    for title in ["Первая", "Вторая"] {
        call(&app, "POST", "/api/v1/requests", Some(&citizen), Some(json!({ "title": title }))).await;
    }
    call(&app, "POST", "/api/v1/requests/1/accept", Some(&inv), None).await;
    call(&app, "POST", "/api/v1/requests/2/reject", Some(&inv), Some(json!({}))).await;
    let (_, v) = call(&app, "GET", "/api/v1/notifications", Some(&citizen), None).await;
    let texts: Vec<&str> = v["items"].as_array().unwrap().iter().map(|n| n["text"].as_str().unwrap()).collect();
    assert_eq!(texts, ["Ваша заявка #2 отклонена", "Ваша заявка #1 принята: создан инцидент #2"]);

    let (s, v) = call(&app, "GET", "/api/v1/staff", Some(&inv), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["staff"].as_array().unwrap().len(), 2);
    let (s, _) = call(&app, "GET", "/api/v1/staff", Some(&citizen), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn duplicates_are_merged_into_the_main_incident() {
    let app = app().await;
    let (_admin, inv, citizen) = three_roles(&app).await;
    let a = json!({ "title": "Основной", "indicators": [{ "type": "phone", "value": "+77001112233" }] });
    let b = json!({ "title": "Дубль", "indicators": [{ "type": "phone", "value": "+77001112233" }, { "type": "domain", "value": "dup.test" }] });
    for body in [a, b, json!({ "title": "Третий" })] {
        call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await;
    }
    let (s, _) = call(&app, "POST", "/api/v1/incidents/2/merge", Some(&citizen), Some(json!({ "into": 1 }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "POST", "/api/v1/incidents/2/merge", Some(&inv), Some(json!({ "into": 2 }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "POST", "/api/v1/incidents/2/merge", Some(&inv), Some(json!({ "into": 99 }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, v) = call(&app, "POST", "/api/v1/incidents/2/merge", Some(&inv), Some(json!({ "into": 1 }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["indicators_moved"], 1, "общий телефон уже был, переехал только домен");
    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&inv), None).await;
    let values: Vec<&str> = v["indicators"].as_array().unwrap().iter().map(|i| i["value"].as_str().unwrap()).collect();
    assert_eq!(values, ["+77001112233", "dup.test"]);
    assert_eq!(v["timeline"].as_array().unwrap().last().unwrap()["kind"], "merged_from");
    let (_, v) = call(&app, "GET", "/api/v1/incidents/2", Some(&inv), None).await;
    assert_eq!((v["incident"]["status"].clone(), v["incident"]["merged_into"].clone()), (json!("closed"), json!(1)));
    assert_eq!(v["indicators"].as_array().unwrap().len(), 0);

    // Повторно объединить нельзя; нельзя и влить в уже влитый инцидент.
    let (s, _) = call(&app, "POST", "/api/v1/incidents/2/merge", Some(&inv), Some(json!({ "into": 3 }))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(&app, "POST", "/api/v1/incidents/3/merge", Some(&inv), Some(json!({ "into": 2 }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn csv_import_export_and_pdf_reports() {
    let app = app().await;
    let (_admin, inv, citizen) = three_roles(&app).await;
    let csv = "title,description,indicators,priority,tags\n\
               Звонок из банка,Просили код,phone:8 700 111 22 33; domain:https://www.Bank-Fake.test/login,high,банк; звонок\n\
               Плохой номер,,phone:12,,\n\
               \"Письмо, с запятой\",\"Текст с \"\"кавычками\"\"\",email:Fraud@Mail.test,,\n\
               Тот же номер,,phone:+7 700 111 22 33,critical,\n\
               Неверный приоритет,,,срочно,\n";
    let (s, _, _) = call_raw(&app, "POST", "/api/v1/import/incidents", &citizen, "text/csv", csv.into()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, body) = call_raw(&app, "POST", "/api/v1/import/incidents", &inv, "text/csv", csv.into()).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["created"], 3);
    let lines: Vec<i64> = v["errors"].as_array().unwrap().iter().map(|e| e["line"].as_i64().unwrap()).collect();
    assert_eq!(lines, [3, 6], "номера строк считаются с шапкой");

    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&inv), None).await;
    assert_eq!((v["incident"]["priority"].clone(), v["incident"]["tags"].clone()), (json!("high"), json!(["банк", "звонок"])));
    let values: Vec<&str> = v["indicators"].as_array().unwrap().iter().map(|i| i["value"].as_str().unwrap()).collect();
    assert_eq!(values, ["+77001112233", "bank-fake.test"], "индикаторы нормализуются как обычно");
    assert_eq!(v["matches"][0]["incident_id"], 3);
    let (_, v) = call(&app, "GET", "/api/v1/incidents/2", Some(&inv), None).await;
    assert_eq!((v["incident"]["title"].clone(), v["incident"]["description"].clone()), (json!("Письмо, с запятой"), json!("Текст с \"кавычками\"")));

    let (s, _, _) = call_raw(&app, "POST", "/api/v1/import/incidents", &inv, "text/csv", "name,phone\nx,y\n".into()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Выгрузка читается обратно тем же разбором.
    let (s, kind, body) = call_raw(&app, "GET", "/api/v1/export/incidents.csv", &inv, "text/plain", String::new()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(kind.starts_with("text/csv"));
    let text = String::from_utf8(body).unwrap();
    assert!(text.starts_with('\u{feff}'), "нужен BOM для Excel");
    let rows = tip_core::parse_csv(&text);
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0][0], "id");
    assert_eq!(rows[2][1], "Письмо, с запятой");
    assert_eq!(rows[2][2], "Текст с \"кавычками\"");
    assert_eq!(rows[1][10], "phone:+77001112233; domain:bank-fake.test");
    let (s, _, _) = call_raw(&app, "GET", "/api/v1/export/incidents.csv", &citizen, "text/plain", String::new()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // PDF по инциденту и по сети (инциденты 1 и 3 делят номер).
    call(&app, "POST", "/api/v1/incidents/1/comments", Some(&inv), Some(json!({ "body": "Қазақша түсініктеме" }))).await;
    let (s, kind, pdf) = call_raw(&app, "GET", "/api/v1/incidents/1/report.pdf", &inv, "text/plain", String::new()).await;
    assert_eq!((s, kind.as_str()), (StatusCode::OK, "application/pdf"));
    assert!(pdf.starts_with(b"%PDF") && pdf.len() > 20_000, "размер {}", pdf.len());
    let (s, kind, pdf) = call_raw(&app, "GET", "/api/v1/networks/1/report.pdf", &inv, "text/plain", String::new()).await;
    assert_eq!((s, kind.as_str()), (StatusCode::OK, "application/pdf"));
    assert!(pdf.starts_with(b"%PDF"));
    let (s, _, _) = call_raw(&app, "GET", "/api/v1/incidents/1/report.pdf", &citizen, "text/plain", String::new()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = call_raw(&app, "GET", "/api/v1/incidents/99/report.pdf", &inv, "text/plain", String::new()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call_raw(&app, "GET", "/api/v1/networks/2/report.pdf", &inv, "text/plain", String::new()).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "одиночный инцидент — не сеть");
}

/// Заглушка Analyzer Service с готовыми ответами.
async fn fake_analyzer_service() -> String {
    let extract = json!({ "success": true, "markers": ["просят код из СМС"], "indicators": [
        { "type": "phone", "value": "8 777 123 45 67", "what": "телефон" },
        { "type": "phone", "value": "+77771234567", "what": "телефон" },
        { "type": "domain", "value": "HTTPS://WWW.Secure-Bank.test/login", "what": "сайт" },
        { "type": "phone", "value": "12", "what": "телефон" } ] });
    let score = json!({ "success": true, "score": 72, "level": "high", "reasons": [{ "points": 30, "text": "молодой домен" }] });
    let summary = json!({ "success": true, "summary": "Сеть из 2 инцидентов." });
    let domain = json!({ "success": true, "result": {
        "domain": "secure-bank.test", "addresses": ["203.0.113.7"], "registered": "2026-11-10", "age_days": 6,
        "registrar": "Example Registrar", "nameservers": ["ns1.example.net"], "status": [], "notes": [] } });
    let stub = Router::new()
        .route("/api/v1/text/extract", axum::routing::post(move || async move { axum::Json(extract) }))
        .route("/api/v1/threat/score", axum::routing::post(move |axum::Json(body): axum::Json<Value>| async move {
            // Ядро должно передать сервису сохранённые сведения о домене.
            let mut reply = score;
            reply["seen_age"] = body["enrichments"]["secure-bank.test"]["age_days"].clone();
            axum::Json(reply)
        }))
        .route("/api/v1/threat/summary", axum::routing::post(move || async move { axum::Json(summary) }))
        .route("/api/v1/enrich/domain", axum::routing::post(move |axum::Json(body): axum::Json<Value>| async move {
            assert_eq!(body["domain"], "secure-bank.test", "наружу уходит только имя сайта");
            axum::Json(domain)
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, stub).await.unwrap() });
    url
}

#[tokio::test]
async fn text_extraction_threat_score_and_domain_enrichment() {
    let app = app().await;
    let (_admin, inv, citizen) = three_roles(&app).await;
    for title in ["Звонок из банка", "Тот же сайт"] {
        let body = json!({ "title": title, "indicators": [{ "type": "url", "value": "https://secure-bank.test/login" }] });
        call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await;
    }

    // Без сервиса: разбора текста и оценки нет, остальное работает.
    let (s, v) = call(&app, "POST", "/api/v1/extract", Some(&citizen), Some(json!({ "text": "звонили с 8 777 123 45 67" }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((v["available"].clone(), v["indicators"].clone()), (json!(false), json!([])));
    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&inv), None).await;
    assert_eq!(v["threat"], Value::Null);
    let (s, _) = call(&app, "POST", "/api/v1/indicator/enrich", Some(&inv), Some(json!({ "type": "domain", "value": "secure-bank.test" }))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);

    let url = fake_analyzer_service().await;
    assert_eq!(register_named(&app, "analyzer-service", &url).await, StatusCode::OK);

    // Найденное в тексте проходит обычную проверку: формат один, повторы и мусор убраны.
    let (_, v) = call(&app, "POST", "/api/v1/extract", Some(&citizen), Some(json!({ "text": "любой текст" }))).await;
    assert_eq!(v["available"], true);
    let found: Vec<(&str, &str)> = v["indicators"].as_array().unwrap().iter().map(|i| (i["type"].as_str().unwrap(), i["value"].as_str().unwrap())).collect();
    assert_eq!(found, [("phone", "+77771234567"), ("domain", "secure-bank.test")]);
    assert_eq!(v["markers"], json!(["просят код из СМС"]));
    let (s, _) = call(&app, "POST", "/api/v1/extract", Some(&citizen), Some(json!({ "text": "я".repeat(20_001) }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&inv), None).await;
    assert_eq!((v["threat"]["score"].clone(), v["threat"]["level"].clone()), (json!(72), json!("high")));
    assert_eq!(v["threat"]["reasons"][0]["text"], "молодой домен");

    // Сведения о домене запрашивает только следователь; для телефона их нет.
    let ask = json!({ "type": "url", "value": "https://secure-bank.test/login" });
    let (s, _) = call(&app, "POST", "/api/v1/indicator/enrich", Some(&citizen), Some(ask.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "POST", "/api/v1/indicator/enrich", Some(&inv), Some(json!({ "type": "phone", "value": "+77771234567" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&app, "POST", "/api/v1/indicator/enrich", Some(&inv), Some(ask)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((v["host"].clone(), v["enrichment"]["age_days"].clone()), (json!("secure-bank.test"), json!(6)));

    // Сохранённые сведения видны на странице индикатора.
    let (_, v) = call(&app, "GET", "/api/v1/indicator?type=url&value=https%3A%2F%2Fsecure-bank.test%2Flogin", Some(&inv), None).await;
    assert_eq!(v["indicator"]["host"], "secure-bank.test");
    assert_eq!(v["enrichment"]["registrar"], "Example Registrar");
    assert_eq!(v["enrichment"]["fetched_by"], "sledovatel");
    assert!(v["enrichment"]["fetched_at"].as_str().unwrap().len() == 19);

    // Описание сети приходит от сервиса.
    let (_, v) = call(&app, "GET", "/api/v1/networks/1", Some(&inv), None).await;
    assert_eq!(v["summary"], "Сеть из 2 инцидентов.");

    // Обычному пользователю оценка видна без причин: в них бывают чужие адреса.
    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&citizen), None).await;
    assert_eq!((v["threat"]["score"].clone(), v["threat"]["reasons"].clone()), (json!(72), json!([])));
}

async fn login_as(app: &Router, name: &str, password: &str, code: Option<&str>) -> (StatusCode, Value) {
    let mut body = json!({ "username": name, "password": password });
    if let Some(c) = code {
        body["code"] = json!(c);
    }
    call(app, "POST", "/api/v1/auth/login", None, Some(body)).await
}

#[tokio::test]
async fn failed_logins_lock_the_account_and_admin_can_unlock() {
    let app = app().await;
    let (admin, _inv, _citizen) = three_roles(&app).await;
    for _ in 0..5 {
        let (s, _) = login_as(&app, "citizen", "wrong-password", None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    // После пяти ошибок не пускает даже верный пароль, и по почте тоже считает.
    let (s, v) = login_as(&app, "citizen", "test-password-1", None).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"]["code"], "too_many_attempts");
    let (s, _) = login_as(&app, "CITIZEN", "test-password-1", None).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "регистр логина не обходит блокировку");
    // Другие учётные записи не задеты.
    let (s, _) = login_as(&app, "sledovatel", "test-password-1", None).await;
    assert_eq!(s, StatusCode::OK);

    // Админ задаёт новый пароль — блокировка снимается, старый пароль не подходит.
    let (s, _) = call(&app, "POST", "/api/v1/users/3/password", Some(&admin), Some(json!({ "password": "short" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "POST", "/api/v1/users/3/password", Some(&admin), Some(json!({ "password": "new-password-2" }))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = login_as(&app, "citizen", "new-password-2", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = login_as(&app, "citizen", "test-password-1", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn password_change_and_two_factor_login() {
    let app = app().await;
    let (_admin, inv, citizen) = three_roles(&app).await;

    // Смена пароля: нужен текущий; вторая сессия закрывается, эта остаётся.
    let (_, second) = login_as(&app, "sledovatel", "test-password-1", None).await;
    let second = second["token"].as_str().unwrap().to_string();
    let (s, _) = call(&app, "POST", "/api/v1/me/password", Some(&inv), Some(json!({ "current": "nope", "new": "brand-new-pass" }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "POST", "/api/v1/me/password", Some(&inv), Some(json!({ "current": "test-password-1", "new": "brand-new-pass" }))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, "GET", "/api/v1/me", Some(&inv), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, "GET", "/api/v1/me", Some(&second), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Двухфакторный вход: секрет, подтверждение кодом, затем вход только с кодом.
    let (s, v) = call(&app, "POST", "/api/v1/me/totp/setup", Some(&inv), None).await;
    assert_eq!(s, StatusCode::OK);
    let secret = v["secret"].as_str().unwrap().to_string();
    assert_eq!(secret.len(), 32);
    assert!(v["uri"].as_str().unwrap().starts_with("otpauth://totp/TIP:sledovatel?secret="));
    let (s, _) = call(&app, "POST", "/api/v1/me/totp/enable", Some(&inv), Some(json!({ "code": "000000" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let now = tip_core::totp_step_now();
    let code = tip_core::totp_code(&secret, now).unwrap();
    let (s, _) = call(&app, "POST", "/api/v1/me/totp/enable", Some(&inv), Some(json!({ "code": code }))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "GET", "/api/v1/me", Some(&inv), None).await;
    assert_eq!(v["user"]["totp_enabled"], true);

    let (s, v) = login_as(&app, "sledovatel", "brand-new-pass", None).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::UNAUTHORIZED, json!("totp_required")));
    let (s, v) = login_as(&app, "sledovatel", "brand-new-pass", Some("123456")).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::UNAUTHORIZED, json!("totp_invalid")));
    // Код, которым включали защиту, второй раз не годится; следующий — годится один раз.
    let (s, _) = login_as(&app, "sledovatel", "brand-new-pass", Some(&code)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let next = tip_core::totp_code(&secret, now + 1).unwrap();
    let (s, _) = login_as(&app, "sledovatel", "brand-new-pass", Some(&next)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = login_as(&app, "sledovatel", "brand-new-pass", Some(&next)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "один код — один вход");

    // Выключить можно только с паролем; у других пользователей ничего не меняется.
    let (s, _) = call(&app, "POST", "/api/v1/me/totp/disable", Some(&inv), Some(json!({ "password": "nope" }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "POST", "/api/v1/me/totp/disable", Some(&inv), Some(json!({ "password": "brand-new-pass" }))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = login_as(&app, "sledovatel", "brand-new-pass", None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "GET", "/api/v1/me", Some(&citizen), None).await;
    assert_eq!(v["user"]["totp_enabled"], false);
}

#[test]
fn totp_matches_the_rfc_6238_test_vector() {
    // RFC 6238, приложение B: секрет «12345678901234567890», время 59 с -> 94287082 (берём 6 цифр).
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(tip_core::totp_code(secret, 59 / 30).unwrap(), "287082");
    assert_eq!(tip_core::totp_code(secret, 1111111109 / 30).unwrap(), "081804");
    assert!(tip_core::totp_code("не base32!", 1).is_none());
}

#[tokio::test]
async fn plain_user_sees_a_masked_incident() {
    let app = app().await;
    let (_admin, inv, citizen) = three_roles(&app).await;
    let inds = json!([
        { "type": "phone", "value": "+77001112233" }, { "type": "email", "value": "fraud@mail.test" },
        { "type": "domain", "value": "secure-bank.test" }, { "type": "url", "value": "https://secure-bank.test/login?id=7" },
        { "type": "other", "value": "@scam_handle" } ]);
    for title in ["Дело", "Связанное"] {
        let body = json!({ "title": title, "description": "Звонили жертве Иванову на +7 700 555 44 33", "indicators": inds });
        call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await;
    }
    call(&app, "POST", "/api/v1/incidents/1/comments", Some(&inv), Some(json!({ "body": "служебная заметка" }))).await;

    let (s, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&citizen), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["restricted"], true);
    assert_eq!(v["incident"]["title"], "Дело");
    assert_eq!(v["incident"]["description"], "", "в описании могут быть чужие данные");
    let values: Vec<&str> = v["indicators"].as_array().unwrap().iter().map(|i| i["value"].as_str().unwrap()).collect();
    assert_eq!(values, ["+7700•••33", "f•••@•••.test", "se•••.test", "https://•••", "@s•••"]);
    assert!(v["indicators"].as_array().unwrap().iter().all(|i| i["sha256"] == ""), "отпечаток позволяет подобрать номер");
    assert_eq!((v["matches"].clone(), v["match_count"].clone()), (json!([]), json!(1)));
    assert_eq!(v["timeline"], json!([]));
    let raw = v.to_string();
    for secret in ["77001112233", "fraud@mail", "secure-bank", "scam_handle", "Иванов", "служебная"] {
        assert!(!raw.contains(secret), "в ответе пользователю осталось «{secret}»");
    }
    // Следователь видит всё как раньше.
    let (_, v) = call(&app, "GET", "/api/v1/incidents/1", Some(&inv), None).await;
    assert_eq!(v["indicators"][0]["value"], "+77001112233");
    assert_eq!(v["restricted"], Value::Null);

    assert_eq!(tip_core::mask("phone", "+77"), "•••");
    assert_eq!(tip_core::mask("url", "http://a.test/x"), "http://•••");
}

#[tokio::test]
async fn audit_log_is_read_only_and_tampering_is_detected() {
    let url = std::env::var("TIP_TEST_DATABASE_URL").unwrap();
    let schema = format!("audit{}", std::process::id());
    let db = tip_core::connect(&url, Some(&schema)).await.unwrap();
    tip_core::init_db(&db).await.unwrap();
    let app = tip_core::build_app(tip_core::AppState::new(db.clone(), "test-token".into()).with_admin_signup(true), "frontend/dist");
    let admin = signup(&app, "admin").await;
    let citizen = signup(&app, "citizen").await;

    let (s, v) = call(&app, "GET", "/api/v1/audit/verify", Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["intact"], true);
    assert!(v["records"].as_i64().unwrap() >= 4);
    let (s, _) = call(&app, "GET", "/api/v1/audit/verify", Some(&citizen), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Обычными запросами журнал не изменить и не очистить.
    for sql in ["UPDATE audit_log SET details = 'подмена' WHERE seq = 2", "DELETE FROM audit_log WHERE seq = 2", "TRUNCATE audit_log"] {
        let err = sqlx::query(sql).execute(&db).await.unwrap_err().to_string();
        assert!(err.contains("журнал действий нельзя изменять"), "{sql}: {err}");
    }
    // Если запрет обойти (отключив триггер), проверка покажет, с какой записи цепочка не сходится.
    sqlx::query("ALTER TABLE audit_log DISABLE TRIGGER audit_no_change").execute(&db).await.unwrap();
    sqlx::query("UPDATE audit_log SET details = 'подмена' WHERE seq = 2").execute(&db).await.unwrap();
    let (_, v) = call(&app, "GET", "/api/v1/audit/verify", Some(&admin), None).await;
    assert_eq!((v["intact"].clone(), v["first_broken"].clone()), (json!(false), json!(2)));
    sqlx::query("DELETE FROM audit_log WHERE seq = 3").execute(&db).await.unwrap();
    let (_, v) = call(&app, "GET", "/api/v1/audit/verify", Some(&admin), None).await;
    assert_eq!(v["first_broken"], 2);
}

#[tokio::test]
async fn responses_carry_security_headers() {
    let app = app().await;
    for path in ["/api/v1/health", "/", "/api/v1/nope"] {
        let res = app.clone().oneshot(Request::builder().uri(path).body(Body::empty()).unwrap()).await.unwrap();
        let h = res.headers();
        let csp = h.get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"), "{path}: {csp}");
        assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff", "{path}");
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY", "{path}");
        assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer", "{path}");
    }
}

/// Поддельный OSINT Service: запоминает, какие номера у него спрашивали.
async fn fake_osint_service(asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> String {
    let a1 = asked.clone();
    let stub = Router::new()
        .route("/api/v1/indicator/analyze", axum::routing::post(move |axum::Json(b): axum::Json<Value>| async move {
            // Номера записываем как раньше: «analyze +7…»; другие типы — с типом: «analyze email a@b».
            let label = if b["type"] == "phone" { String::new() } else { format!("{} ", b["type"].as_str().unwrap()) };
            a1.lock().unwrap().push(format!("analyze {label}{}", b["value"].as_str().unwrap()));
            if b["value"] == "+70000000000" {
                let err = json!({ "success": false, "error": { "code": "bad_request", "message": "неверный номер" } });
                return (StatusCode::BAD_REQUEST, axum::Json(err));
            }
            if b["type"] == "email" {
                return (StatusCode::OK, axum::Json(json!({ "success": true, "value": b["value"], "findings": [
                    { "module": "email.disposable", "attribute": "email.disposable", "value": true, "confidence": "confirmed",
                      "evidence": "Домен в списке временной почты" } ],
                    "limitations": [], "errors": [], "ran": ["email.disposable"], "skipped": [], "hidden_ephemeral": 0 })));
            }
            (StatusCode::OK, axum::Json(json!({ "success": true, "phone": b["phone"], "findings": [
                { "module": "phone.numbering", "attribute": "phone.region", "value": "KZ", "confidence": "high" },
                { "module": "phone.numbering", "attribute": "phone.valid", "value": true, "confidence": "high" } ],
                "limitations": [], "errors": [], "ran": ["phone.numbering"], "skipped": [], "hidden_ephemeral": 0 })))
        }))
        .route("/api/v1/indicator/mentions", axum::routing::post(move |axum::Json(b): axum::Json<Value>| async move {
            let label = if b["type"] == "phone" { String::new() } else { format!("{} ", b["type"].as_str().unwrap()) };
            asked.lock().unwrap().push(format!("mentions {label}{}", b["value"].as_str().unwrap()));
            // Каналы Telegram из настроек Collector Service передаются вместе с номером.
            if let Some(ch) = b["tg_channels"].as_array().filter(|c| !c.is_empty()) {
                asked.lock().unwrap().push(format!("channels {}", ch.iter().filter_map(|c| c.as_str()).collect::<Vec<_>>().join(",")));
            }
            axum::Json(json!({ "success": true, "phone": b["phone"], "findings": [
                { "module": "mentions.phone", "attribute": "mention.phone",
                  "value": { "url": "https://ads.test/1", "title": "Объявление" }, "confidence": "medium" } ],
                "limitations": [], "errors": [], "ran": ["mentions.phone"], "skipped": [], "hidden_ephemeral": 1 }))
        }))
        .route("/api/v1/username/candidates", axum::routing::post(|axum::Json(b): axum::Json<Value>| async move {
            let list = if b["type"] == "name" {
                json!([{ "username": "ivan.ivanov", "how": "имя.фамилия" }, { "username": "bank_support_kz", "how": "для теста — уже в базе" }])
            } else {
                json!([{ "username": "bank_suport_kz", "how": "двойник" }])
            };
            axum::Json(json!({ "success": true, "candidates": list }))
        }))
        .route("/api/v1/username/check", axum::routing::post(|axum::Json(b): axum::Json<Value>| async move {
            axum::Json(json!({ "success": true, "username": b["username"], "sites_checked": 500, "errors": [], "limitations": ["Совпадает только имя"],
                "findings": [{ "module": "local.files", "attribute": "local.files", "value": "phone=+7707; Строка=2", "confidence": "confirmed", "source": "/data/leads.csv", "url": "file:///data/leads.csv" }],
                "extra_errors": ["site:vk.com bank_support_kz: HTTP 202"],
                "profiles": [{ "site": "GitHub", "url": format!("https://github.com/{}", b["username"].as_str().unwrap()), "tags": ["coding"], "check": "status_code", "similar": false }] }))
        }))
        .route("/api/v1/health", axum::routing::get(|| async {
            axum::Json(json!({ "success": true, "mentions_available": true, "mentions_reason": null }))
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, stub).await.unwrap() });
    url
}

#[tokio::test]
async fn phones_from_the_database_are_checked_by_osint_service() {
    let st = state().await;
    let app = tip_core::build_app(st.clone(), "frontend/dist");
    let (admin, inv, citizen) = three_roles(&app).await;
    // +77001112233 — в двух инцидентах, +77005556677 — в одном.
    // +70000000000 сервис не разбирает; он первый в очереди, но не должен её держать.
    for inds in [
        json!([{ "type": "phone", "value": "+77001112233" }, { "type": "phone", "value": "+70000000000" }]),
        json!([{ "type": "phone", "value": "+77001112233" }, { "type": "phone", "value": "+77005556677" }, { "type": "phone", "value": "+70000000000" }]),
        json!([{ "type": "phone", "value": "+70000000000" }]),
    ] {
        let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(json!({ "title": "Звонок", "indicators": inds }))).await;
        assert_eq!(s, StatusCode::CREATED);
    }

    // Без сервиса проверка ничего не делает, кнопка честно сообщает о недоступности.
    assert_eq!(tip_core::osint_tick(&st).await.unwrap(), (0, 0));
    let (s, _) = call(&app, "POST", "/api/v1/indicator/osint", Some(&inv), Some(json!({ "value": "+77001112233" }))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);

    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let url = fake_osint_service(asked.clone()).await;
    assert_eq!(register_named(&app, "osint-service", &url).await, StatusCode::OK);

    // Офлайн-анализ — для всех номеров базы; поиск упоминаний по умолчанию выключен.
    assert_eq!(tip_core::osint_tick(&st).await.unwrap(), (3, 0));
    assert_eq!(tip_core::osint_tick(&st).await.unwrap(), (0, 0), "повторно не проверяет");
    assert_eq!(*asked.lock().unwrap(), ["analyze +70000000000", "analyze +77001112233", "analyze +77005556677"]);

    // Настройки меняет только администратор.
    let on = json!({ "mentions_enabled": true, "daily_limit": 1 });
    let (s, _) = call(&app, "PATCH", "/api/v1/settings/osint", Some(&inv), Some(on.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "PATCH", "/api/v1/settings/osint", Some(&admin), Some(json!({ "daily_limit": 0 }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "PATCH", "/api/v1/settings/osint", Some(&admin), Some(on)).await;
    assert_eq!(s, StatusCode::OK);

    // Упоминания ищутся только для номера из двух инцидентов, и не больше лимита в сутки.
    assert_eq!(tip_core::osint_tick(&st).await.unwrap(), (0, 1));
    assert_eq!(tip_core::osint_tick(&st).await.unwrap(), (0, 0), "лимит исчерпан");
    assert_eq!(asked.lock().unwrap().last().unwrap(), "mentions +77001112233");
    assert!(!asked.lock().unwrap().iter().any(|a| a == "mentions +77005556677"));

    let (_, v) = call(&app, "GET", "/api/v1/settings/osint", Some(&admin), None).await;
    assert_eq!((v["mentions_enabled"].clone(), v["service_up"].clone(), v["mentions_available"].clone()), (json!(true), json!(true), json!(true)));
    assert_eq!((v["phones"].clone(), v["offline_checked"].clone(), v["mentions_today"].clone(), v["candidates"].clone()), (json!(3), json!(3), json!(1), json!(1)));
    assert!(!asked.lock().unwrap().iter().any(|a| a == "mentions +70000000000"), "неверный номер наружу не уходит");

    // Результат виден на странице номера.
    let (_, v) = call(&app, "GET", "/api/v1/indicator?type=phone&value=%2B77001112233", Some(&inv), None).await;
    assert_eq!(v["osint"]["offline"]["findings"][0]["value"], "KZ");
    assert_eq!(v["osint"]["mentions"]["findings"][0]["value"]["url"], "https://ads.test/1");
    assert_eq!(v["osint"]["mentions_by"], "автоматически");

    // Следователь может проверить номер сам — но только номер из базы.
    let (s, _) = call(&app, "POST", "/api/v1/indicator/osint", Some(&citizen), Some(json!({ "value": "+77005556677" }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "POST", "/api/v1/indicator/osint", Some(&inv), Some(json!({ "value": "+77009998877" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, cfg) = call(&app, "GET", "/api/v1/settings/collector", Some(&admin), None).await;
    let mut cfg = cfg["config"].clone();
    cfg["channels"] = json!(["@police_kz", "antifraud_kz"]);
    let (s, _) = call(&app, "PUT", "/api/v1/settings/collector", Some(&admin), Some(cfg)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(&app, "POST", "/api/v1/indicator/osint", Some(&inv), Some(json!({ "value": "8 700 555 66 77" }))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["started"], true, "поиск упоминаний идёт в фоне");
    // Результат появляется на странице номера, когда фоновый поиск закончится.
    let mut done = Value::Null;
    for _ in 0..50 {
        let (_, v) = call(&app, "GET", "/api/v1/indicator?type=phone&value=%2B77005556677", Some(&inv), None).await;
        if v["osint"]["mentions_pending"] == false && !v["osint"]["mentions_at"].is_null() {
            done = v;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(done["osint"]["mentions_by"], "sledovatel");
    assert!(asked.lock().unwrap().iter().any(|a| a == "channels @police_kz,antifraud_kz"), "каналы Collector ушли в поиск: {:?}", asked.lock().unwrap());
    assert_eq!(done["osint"]["mentions_error"], Value::Null);
    assert!(!asked.lock().unwrap().iter().any(|a| a.contains("+77009998877")), "чужие номера не уходят в сервис");

    // Всё записано в журнал.
    let (_, v) = call(&app, "GET", "/api/v1/audit", Some(&admin), None).await;
    let actions: Vec<String> = v["entries"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap().to_string()).collect();
    for a in ["osint.settings", "osint.mentions", "osint.check"] {
        assert!(actions.iter().any(|x| x == a), "нет {a} в журнале: {actions:?}");
    }
}

async fn internal(app: &Router, method: &str, path: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path).header("x-service-token", token);
    let req = match body {
        Some(b) => {
            req = req.header("content-type", "application/json");
            req.body(Body::from(b.to_string())).unwrap()
        }
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn collector_findings_queue() {
    let app = app().await;
    let (admin, inv, citizen) = three_roles(&app).await;
    let body = json!({ "title": "Звонок", "indicators": [{ "type": "domain", "value": "known-phish.test" }] });
    let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await;
    assert_eq!(s, StatusCode::CREATED);

    // Настройки для сервиса — только по токену; по умолчанию есть бренды и ключевые слова.
    let (s, _) = internal(&app, "GET", "/api/v1/internal/collector/config", "wrong", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, cfg) = internal(&app, "GET", "/api/v1/internal/collector/config", "test-token", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(cfg["brands"].as_array().unwrap().iter().any(|b| b == "kaspi.kz"));
    assert_eq!(cfg["feeds_enabled"], true);

    // Находки: из фида со всего мира остаётся только то, что уже есть в базе.
    let items = json!({ "items": [
        { "source": "feed:openphish", "type": "url", "value": "https://known-phish.test/pay", "keep_if_known": true },
        { "source": "feed:openphish", "type": "url", "value": "https://elsewhere.test/x", "keep_if_known": true },
        { "source": "ct", "type": "domain", "value": "kaspi-bonus.test", "matched": "kaspi", "context": "Новый сертификат" },
        { "source": "telegram:police_kz", "type": "phone", "value": "8 707 123 45 67", "context": "Звонят от банка", "url": "https://t.me/police_kz/10" },
        { "source": "telegram:police_kz", "type": "phone", "value": "12", "context": "мусор" },
        { "source": "ct", "type": "domain", "value": "kaspi-bonus.test" },
    ] });
    let (s, v) = internal(&app, "POST", "/api/v1/internal/findings", "test-token", Some(items)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["stored"], 4, "чужая ссылка и мусор не сохраняются");

    // Очередь видит следователь; совпадения с базой — первыми, повтор увеличил счётчик.
    let (s, _) = call(&app, "GET", "/api/v1/findings", Some(&citizen), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, v) = call(&app, "GET", "/api/v1/findings", Some(&inv), None).await;
    assert_eq!(v["total"], 3);
    let f = v["findings"].as_array().unwrap();
    assert_eq!((f[0]["value"].clone(), f[0]["known"].clone()), (json!("https://known-phish.test/pay"), json!(true)));
    let ct = f.iter().find(|x| x["source"] == "ct").unwrap();
    assert_eq!(ct["seen"], 2);
    assert_eq!(ct["status"], "new");
    let (_, v) = call(&app, "GET", "/api/v1/findings?source=telegram", Some(&inv), None).await;
    assert_eq!(v["findings"][0]["value"], "+77071234567");
    let phone_id = v["findings"][0]["id"].as_i64().unwrap();

    // Принять: новый инцидент с индикатором и источником в описании.
    let (s, v) = call(&app, "POST", &format!("/api/v1/findings/{phone_id}/accept"), Some(&inv), Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK);
    let inc = v["incident_id"].as_i64().unwrap();
    let (_, v) = call(&app, "GET", &format!("/api/v1/incidents/{inc}"), Some(&inv), None).await;
    assert_eq!(v["indicators"][0]["value"], "+77071234567");
    assert!(v["incident"]["description"].as_str().unwrap().contains("https://t.me/police_kz/10"));
    let (s, _) = call(&app, "POST", &format!("/api/v1/findings/{phone_id}/accept"), Some(&inv), Some(json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "дважды не принимается");

    // Принять в существующий инцидент.
    let ct_id = ct["id"].as_i64().unwrap();
    let (s, v) = call(&app, "POST", &format!("/api/v1/findings/{ct_id}/accept"), Some(&inv), Some(json!({ "incident_id": 1 }))).await;
    assert_eq!((s, v["incident_id"].clone()), (StatusCode::OK, json!(1)));

    // Отклонить; повтор той же находки решение не меняет.
    let (_, v) = call(&app, "GET", "/api/v1/findings", Some(&inv), None).await;
    let last = v["findings"][0]["id"].as_i64().unwrap();
    let (_, v) = call(&app, "POST", "/api/v1/findings/reject", Some(&inv), Some(json!({ "ids": [last], "comment": "сайт банка-партнёра" }))).await;
    assert_eq!(v["rejected"], 1);
    let again = json!({ "items": [{ "source": "feed:openphish", "type": "url", "value": "https://known-phish.test/pay", "keep_if_known": true }] });
    internal(&app, "POST", "/api/v1/internal/findings", "test-token", Some(again)).await;
    let (_, v) = call(&app, "GET", "/api/v1/findings", Some(&inv), None).await;
    assert_eq!(v["total"], 0);
    assert_eq!((v["counts"]["accepted"].clone(), v["counts"]["rejected"].clone()), (json!(2), json!(1)));

    // Страница индикатора показывает, где он встречался.
    let (_, v) = call(&app, "GET", "/api/v1/indicator?type=domain&value=known-phish.test", Some(&inv), None).await;
    assert_eq!(v["sightings"][0]["source"], "feed:openphish");

    // Настройки сбора меняет администратор; короткие ключевые слова не принимаются.
    let mut c = cfg.clone();
    c["keywords"] = json!(["olx"]);
    let (s, _) = call(&app, "PUT", "/api/v1/settings/collector", Some(&admin), Some(c.clone())).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    c["keywords"] = json!(["kaspi"]);
    c["channels"] = json!(["@police_kz"]);
    c["ct_enabled"] = json!(false);
    let (s, _) = call(&app, "PUT", "/api/v1/settings/collector", Some(&inv), Some(c.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "PUT", "/api/v1/settings/collector", Some(&admin), Some(c)).await;
    assert_eq!(s, StatusCode::OK);
    let (_, cfg) = internal(&app, "GET", "/api/v1/internal/collector/config", "test-token", None).await;
    assert_eq!((cfg["channels"].clone(), cfg["ct_enabled"].clone()), (json!(["@police_kz"]), json!(false)));
    let (_, v) = call(&app, "GET", "/api/v1/settings/collector", Some(&admin), None).await;
    assert_eq!(v["service_up"], false);
    let (s, _) = call(&app, "POST", "/api/v1/collector/run", Some(&admin), Some(json!({ "source": "feeds" }))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn usernames_are_a_type_and_are_checked_on_demand() {
    let st = state().await;
    let app = tip_core::build_app(st.clone(), "frontend/dist");
    let (_admin, inv, citizen) = three_roles(&app).await;
    // Ник хранится без «@» и в нижнем регистре; неверный ник не принимается.
    let body = json!({ "title": "Менеджер в Telegram", "indicators": [{ "type": "username", "value": "@Bank_Support_KZ" }] });
    let (s, v) = call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, v) = call(&app, "GET", &format!("/api/v1/incidents/{}", v["incident_id"]), Some(&inv), None).await;
    assert_eq!((v["indicators"][0]["type"].clone(), v["indicators"][0]["value"].clone()), (json!("username"), json!("bank_support_kz")));
    let bad = json!({ "title": "x", "indicators": [{ "type": "username", "value": "ник с пробелом" }] });
    let (s, _) = call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Без сервиса — честный отказ; пользователь проверять не может; чужой ник — нет.
    let (s, _) = call(&app, "POST", "/api/v1/indicator/username", Some(&inv), Some(json!({ "value": "bank_support_kz" }))).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let url = fake_osint_service(asked).await;
    assert_eq!(register_named(&app, "osint-service", &url).await, StatusCode::OK);
    let (s, _) = call(&app, "POST", "/api/v1/indicator/username", Some(&citizen), Some(json!({ "value": "bank_support_kz" }))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "POST", "/api/v1/indicator/username", Some(&inv), Some(json!({ "value": "someone_else" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, v) = call(&app, "POST", "/api/v1/indicator/username", Some(&inv), Some(json!({ "value": "@BANK_SUPPORT_KZ" }))).await;
    assert_eq!((s, v["started"].clone()), (StatusCode::OK, json!(true)));
    let mut done = Value::Null;
    for _ in 0..50 {
        let (_, v) = call(&app, "GET", "/api/v1/indicator?type=username&value=bank_support_kz", Some(&inv), None).await;
        if v["username_osint"]["pending"] == false && !v["username_osint"]["result"].is_null() {
            done = v;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let u = &done["username_osint"];
    assert_eq!(u["result"]["profiles"][0]["url"], "https://github.com/bank_support_kz");
    assert_eq!(u["result"]["findings"][0]["module"], "local.files");
    assert_eq!(u["result"]["extra_errors"][0], "site:vk.com bank_support_kz: HTTP 202");
    assert_eq!((u["result"]["sites_checked"].clone(), u["checked_by"].clone()), (json!(500), json!("sledovatel")));
}

#[tokio::test]
async fn emails_and_full_names_are_checked_too() {
    let st = state().await;
    let app = tip_core::build_app(st.clone(), "frontend/dist");
    let (_admin, inv, citizen) = three_roles(&app).await;
    // ФИО — отдельный тип: слова с заглавной, лишние пробелы убираются; одно слово — не ФИО.
    let body = json!({ "title": "Звонок «из банка»", "indicators": [
        { "type": "name", "value": "  иванов   иван-петр  " }, { "type": "email", "value": "Scam@Temp-Mail.test" },
        { "type": "phone", "value": "+998 90 123 45 67" } ] });
    let (s, v) = call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await;
    assert_eq!(s, StatusCode::CREATED);
    let id = v["incident_id"].clone();
    let (_, v) = call(&app, "GET", &format!("/api/v1/incidents/{id}"), Some(&inv), None).await;
    let vals: Vec<&str> = v["indicators"].as_array().unwrap().iter().map(|i| i["value"].as_str().unwrap()).collect();
    assert!(vals.contains(&"Иванов Иван-Петр") && vals.contains(&"+998901234567") && vals.contains(&"scam@temp-mail.test"), "{vals:?}");
    let bad = json!({ "title": "x", "indicators": [{ "type": "name", "value": "Иванов" }] });
    assert_eq!(call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(bad)).await.0, StatusCode::BAD_REQUEST);
    // Обычный пользователь видит ФИО только по первым буквам.
    let (_, v) = call(&app, "GET", &format!("/api/v1/incidents/{id}"), Some(&citizen), None).await;
    let shown: Vec<&str> = v["indicators"].as_array().unwrap().iter().map(|i| i["value"].as_str().unwrap()).collect();
    assert!(shown.contains(&"И••• И•••"), "{shown:?}");

    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let url = fake_osint_service(asked.clone()).await;
    assert_eq!(register_named(&app, "osint-service", &url).await, StatusCode::OK);
    // Фоновый разбор: номер любой страны и почта; ФИО без поиска по сайтам не разбирается.
    assert_eq!(tip_core::osint_tick(&st).await.unwrap(), (2, 0));
    {
        let a = asked.lock().unwrap();
        assert!(a.iter().any(|x| x == "analyze +998901234567") && a.iter().any(|x| x == "analyze email scam@temp-mail.test"), "{a:?}");
        assert!(!a.iter().any(|x| x.contains("Иванов")), "ФИО без кнопки наружу не уходит");
    }
    let (_, v) = call(&app, "GET", "/api/v1/indicator?type=email&value=scam%40temp-mail.test", Some(&inv), None).await;
    assert_eq!(v["osint"]["offline"]["findings"][0]["attribute"], "email.disposable");

    // Кнопка для ФИО: поиск упоминаний в фоне, результат на странице ФИО.
    let (s, _) = call(&app, "POST", "/api/v1/indicator/osint", Some(&inv), Some(json!({ "type": "name", "value": "Петров Пётр" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "чужое ФИО не проверяется");
    let (s, _) = call(&app, "POST", "/api/v1/indicator/osint", Some(&inv), Some(json!({ "type": "url", "value": "https://x.test" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "ссылки нет в базе");
    let (s, _) = call(&app, "POST", "/api/v1/indicator/osint", Some(&inv), Some(json!({ "type": "other", "value": "x" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&app, "POST", "/api/v1/indicator/osint", Some(&inv), Some(json!({ "type": "name", "value": "иванов иван-петр" }))).await;
    assert_eq!((s, v["started"].clone()), (StatusCode::OK, json!(true)));
    let mut done = Value::Null;
    for _ in 0..50 {
        let (_, v) = call(&app, "GET", "/api/v1/indicator?type=name&value=%D0%98%D0%B2%D0%B0%D0%BD%D0%BE%D0%B2%20%D0%98%D0%B2%D0%B0%D0%BD-%D0%9F%D0%B5%D1%82%D1%80", Some(&inv), None).await;
        if v["osint"]["mentions_pending"] == false && !v["osint"]["mentions_at"].is_null() {
            done = v;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(done["osint"]["mentions_by"], "sledovatel");
    assert!(asked.lock().unwrap().iter().any(|x| x == "mentions name Иванов Иван-Петр"));
}

#[tokio::test]
async fn username_candidates_are_built_from_database_values_only() {
    let st = state().await;
    let app = tip_core::build_app(st.clone(), "frontend/dist");
    let (_admin, inv, citizen) = three_roles(&app).await;
    let body = json!({ "title": "Звонок", "indicators": [{ "type": "name", "value": "Иванов Иван" }, { "type": "username", "value": "bank_support_kz" }] });
    assert_eq!(call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await.0, StatusCode::CREATED);
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let url = fake_osint_service(asked).await;
    assert_eq!(register_named(&app, "osint-service", &url).await, StatusCode::OK);

    // Варианты — только для ФИО и ников из базы и только следователю.
    let from_name = json!({ "type": "name", "value": "иванов иван" });
    assert_eq!(call(&app, "POST", "/api/v1/indicator/username-candidates", Some(&citizen), Some(from_name.clone())).await.0, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "POST", "/api/v1/indicator/username-candidates", Some(&inv), Some(json!({ "type": "name", "value": "Петров Пётр" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, "POST", "/api/v1/indicator/username-candidates", Some(&inv), Some(json!({ "type": "phone", "value": "+77071234567" }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&app, "POST", "/api/v1/indicator/username-candidates", Some(&inv), Some(from_name)).await;
    assert_eq!(s, StatusCode::OK);
    let c = v["candidates"].as_array().unwrap();
    assert_eq!((c[0]["username"].clone(), c[0]["incidents"].clone()), (json!("ivan.ivanov"), json!(0)));
    assert_eq!(c[1]["incidents"], 1, "вариант, который уже есть в базе, помечен");
    assert_eq!(c[0]["check"]["result"], Value::Null);

    // Вариант, которого нет в базе, проверяется только вместе с исходным ФИО из базы.
    let (s, _) = call(&app, "POST", "/api/v1/indicator/username", Some(&inv), Some(json!({ "value": "ivan.ivanov" }))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let wrong = json!({ "value": "ivan.ivanov", "from_type": "name", "from_value": "Петров Пётр" });
    assert_eq!(call(&app, "POST", "/api/v1/indicator/username", Some(&inv), Some(wrong)).await.0, StatusCode::NOT_FOUND);
    let not_candidate = json!({ "value": "someone_else", "from_type": "name", "from_value": "Иванов Иван" });
    assert_eq!(call(&app, "POST", "/api/v1/indicator/username", Some(&inv), Some(not_candidate)).await.0, StatusCode::NOT_FOUND);
    let ok_body = json!({ "value": "ivan.ivanov", "from_type": "name", "from_value": "Иванов Иван" });
    let (s, v) = call(&app, "POST", "/api/v1/indicator/username", Some(&inv), Some(ok_body)).await;
    assert_eq!((s, v["started"].clone()), (StatusCode::OK, json!(true)));
    let mut checked = false;
    for _ in 0..50 {
        let (_, v) = call(&app, "POST", "/api/v1/indicator/username-candidates", Some(&inv), Some(json!({ "type": "name", "value": "Иванов Иван" }))).await;
        if !v["candidates"][0]["check"]["result"].is_null() {
            assert_eq!(v["candidates"][0]["check"]["result"]["profiles"][0]["url"], "https://github.com/ivan.ivanov");
            checked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(checked, "результат проверки варианта виден в списке вариантов");
    let (_, v) = call(&app, "GET", "/api/v1/audit", Some(&_admin), None).await;
    assert!(v["entries"].as_array().unwrap().iter().any(|e| e["details"].as_str().unwrap_or("").contains("вариант из name Иванов Иван")));
}

#[tokio::test]
async fn sites_and_links_get_archive_history() {
    let st = state().await;
    let app = tip_core::build_app(st.clone(), "frontend/dist");
    let (_admin, inv, _citizen) = three_roles(&app).await;
    let body = json!({ "title": "Фишинг", "indicators": [{ "type": "url", "value": "https://www.kaspiy.test/login" }] });
    assert_eq!(call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await.0, StatusCode::CREATED);
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let url = fake_osint_service(asked.clone()).await;
    assert_eq!(register_named(&app, "osint-service", &url).await, StatusCode::OK);
    // Ссылка проверяется по своему сайту; сайт не разбирается в фоне — только по кнопке.
    assert_eq!(tip_core::osint_tick(&st).await.unwrap(), (0, 0));
    let (s, v) = call(&app, "POST", "/api/v1/indicator/osint", Some(&inv), Some(json!({ "type": "url", "value": "https://www.kaspiy.test/login" }))).await;
    assert_eq!((s, v["started"].clone()), (StatusCode::OK, json!(true)));
    let mut done = Value::Null;
    for _ in 0..50 {
        let (_, v) = call(&app, "GET", "/api/v1/indicator?type=url&value=https%3A%2F%2Fwww.kaspiy.test%2Flogin", Some(&inv), None).await;
        if !v["osint"]["mentions_at"].is_null() {
            done = v;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(done["osint"]["mentions_by"], "sledovatel");
    assert!(asked.lock().unwrap().iter().any(|a| a == "mentions domain kaspiy.test"), "{:?}", asked.lock().unwrap());
}

async fn call_h(app: &Router, method: &str, path: &str, headers: &[(&str, &str)], body: Option<Value>) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn browser_session_lives_in_an_httponly_cookie() {
    let app = app().await;
    signup(&app, "owner").await;
    let creds = json!({ "username": "owner", "password": "test-password-1" });
    let (s, h, _) = call_h(&app, "POST", "/api/v1/auth/login", &[], Some(creds.clone())).await;
    assert_eq!(s, StatusCode::OK);
    let cookie = h.get("set-cookie").unwrap().to_str().unwrap().to_string();
    for part in ["tip_session=", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=2592000"] {
        assert!(cookie.contains(part), "{cookie}");
    }
    assert!(!cookie.contains("Secure"), "по http локально без Secure");
    let pair = cookie.split(';').next().unwrap().to_string();

    // Кука сама по себе открывает чтение…
    let (s, _, v) = call_h(&app, "GET", "/api/v1/me", &[("cookie", &pair)], None).await;
    assert_eq!((s, v["user"]["username"].clone()), (StatusCode::OK, json!("owner")));
    // …а изменяющий запрос без X-Requested-With отклоняется (CSRF).
    let inc = json!({ "title": "x" });
    let (s, _, v) = call_h(&app, "POST", "/api/v1/incidents", &[("cookie", &pair)], Some(inc.clone())).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("csrf")));
    let (s, _, _) = call_h(&app, "POST", "/api/v1/incidents", &[("cookie", &pair), ("x-requested-with", "tip")], Some(inc)).await;
    assert_eq!(s, StatusCode::CREATED);
    // Подделанная кука не проходит.
    let (s, _, _) = call_h(&app, "GET", "/api/v1/me", &[("cookie", "tip_session=zz")], None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Без «запомнить меня» — кука до закрытия браузера.
    let mut short = creds.clone();
    short["remember"] = json!(false);
    let (_, h, _) = call_h(&app, "POST", "/api/v1/auth/login", &[], Some(short)).await;
    assert!(!h.get("set-cookie").unwrap().to_str().unwrap().contains("Max-Age"));

    // Выход стирает куку и закрывает сессию.
    let (s, h, _) = call_h(&app, "POST", "/api/v1/auth/logout", &[("cookie", &pair), ("x-requested-with", "tip")], None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.get("set-cookie").unwrap().to_str().unwrap().contains("Max-Age=0"));
    let (s, _, _) = call_h(&app, "GET", "/api/v1/me", &[("cookie", &pair)], None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_admin_role_is_never_given_by_signup_on_a_server() {
    // Как на сервере: без TIP_ADMIN_SIGNUP. Ни первый пользователь, ни почта администратора не дают роль.
    let db_state = {
        let url = std::env::var("TIP_TEST_DATABASE_URL").unwrap();
        let schema = format!("srv{}", std::process::id());
        let db = tip_core::connect(&url, Some(&schema)).await.unwrap();
        tip_core::init_db(&db).await.unwrap();
        db
    };
    let st = tip_core::AppState::new(db_state.clone(), "t".into())
        .with_admin_email(Some("boss@tip.test".into()))
        .with_trusted_proxy(true)
        .with_cookie_secure(true);
    let app = tip_core::build_app(st, "frontend/dist");
    for (name, email) in [("first", "first@tip.test"), ("faker", "boss@tip.test")] {
        let body = json!({ "username": name, "email": email, "password": "test-password-1" });
        let (s, _, v) = call_h(&app, "POST", "/api/v1/auth/register", &[("x-forwarded-for", "10.0.0.1")], Some(body)).await;
        assert_eq!((s, v["user"]["role"].clone()), (StatusCode::CREATED, json!("user")), "{name}");
    }
    // Администратор — только из консоли.
    assert!(tip_core::create_admin(&db_state, "boss", "boss2@tip.test", "short").await.is_err());
    assert!(tip_core::create_admin(&db_state, "first", "x@tip.test", "long-enough-pass").await.is_err(), "логин занят");
    assert_eq!(tip_core::create_admin(&db_state, "boss", "boss2@tip.test", "long-enough-pass").await.unwrap(), "boss");
    let (_, h, v) = call_h(&app, "POST", "/api/v1/auth/login", &[], Some(json!({ "username": "boss", "password": "long-enough-pass" }))).await;
    assert_eq!(v["user"]["role"], "admin");
    assert!(h.get("set-cookie").unwrap().to_str().unwrap().contains("; Secure"), "на сервере кука только по HTTPS");

    // Не больше 5 регистраций с одного адреса подряд (две уже были).
    let mut last = StatusCode::OK;
    for i in 0..4 {
        let body = json!({ "username": format!("bot{i}"), "email": format!("bot{i}@tip.test"), "password": "test-password-1" });
        last = call_h(&app, "POST", "/api/v1/auth/register", &[("x-forwarded-for", "10.0.0.1")], Some(body)).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let body = json!({ "username": "other", "email": "other@tip.test", "password": "test-password-1" });
    assert_eq!(call_h(&app, "POST", "/api/v1/auth/register", &[("x-forwarded-for", "10.0.0.2")], Some(body)).await.0, StatusCode::CREATED);
    // Короткий пароль не принимается.
    let body = json!({ "username": "shorty", "email": "s@tip.test", "password": "123456789" });
    assert_eq!(call_h(&app, "POST", "/api/v1/auth/register", &[("x-forwarded-for", "10.0.0.3")], Some(body)).await.0, StatusCode::BAD_REQUEST);

    // Закрытая регистрация.
    let closed = tip_core::build_app(tip_core::AppState::new(db_state, "t".into()).with_signup_open(false), "frontend/dist");
    let body = json!({ "username": "late", "email": "late@tip.test", "password": "test-password-1" });
    let (s, _, v) = call_h(&closed, "POST", "/api/v1/auth/register", &[], Some(body)).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("signup_closed")));
}

#[tokio::test]
async fn staff_must_enable_two_factor_before_working() {
    let st = state().await;
    let (admin, _inv, citizen) = three_roles(&tip_core::build_app(st.clone(), "frontend/dist")).await;
    // Требование включается после раздачи ролей (как при обновлении сервера, где пользователи уже есть).
    let app = tip_core::build_app(st.with_require_2fa(true), "frontend/dist");
    // Администратор без 2FA видит только профиль: работа закрыта, пока не включит.
    let (_, v) = call(&app, "GET", "/api/v1/me", Some(&admin), None).await;
    assert_eq!(v["user"]["must_enroll_2fa"], true);
    let (s, v) = call(&app, "GET", "/api/v1/incidents", Some(&admin), None).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("totp_setup_required")));
    assert_eq!(call(&app, "GET", "/api/v1/users", Some(&admin), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "GET", "/api/v1/me/sessions", Some(&admin), None).await.0, StatusCode::OK);
    // Обычному пользователю 2FA не обязателен.
    let (_, v) = call(&app, "GET", "/api/v1/me", Some(&citizen), None).await;
    assert_eq!(v["user"]["must_enroll_2fa"], false);
    assert_eq!(call(&app, "GET", "/api/v1/incidents", Some(&citizen), None).await.0, StatusCode::OK);
    // Включил — работа открыта.
    let (s, v) = call(&app, "POST", "/api/v1/me/totp/setup", Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);
    let secret = v["secret"].as_str().unwrap().to_string();
    let code = tip_core::totp_code(&secret, tip_core::totp_step_now()).unwrap();
    assert_eq!(call(&app, "POST", "/api/v1/me/totp/enable", Some(&admin), Some(json!({ "code": code }))).await.0, StatusCode::OK);
    assert_eq!(call(&app, "GET", "/api/v1/incidents", Some(&admin), None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn sessions_are_listed_and_can_be_closed_remotely() {
    let app = app().await;
    signup(&app, "owner").await;
    let creds = json!({ "username": "owner", "password": "test-password-1" });
    let mut tokens = Vec::new();
    for agent in ["Firefox на ноутбуке", "Chrome на телефоне", "Safari на планшете"] {
        let (_, _, v) = call_h(&app, "POST", "/api/v1/auth/login", &[("user-agent", agent)], Some(creds.clone())).await;
        tokens.push(v["token"].as_str().unwrap().to_string());
    }
    let (s, v) = call(&app, "GET", "/api/v1/me/sessions", Some(&tokens[0]), None).await;
    assert_eq!(s, StatusCode::OK);
    let list = v["sessions"].as_array().unwrap();
    assert_eq!(list.len(), 4, "регистрация в тестах тоже входит");
    let me = list.iter().find(|x| x["current"] == true).unwrap();
    assert_eq!(me["user_agent"], "Firefox на ноутбуке");
    let phone = list.iter().find(|x| x["user_agent"] == "Chrome на телефоне").unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!(phone.len(), 16);

    // Закрыть потерянный телефон; текущую сессию так закрыть нельзя.
    let (s, _) = call(&app, "DELETE", &format!("/api/v1/me/sessions/{phone}"), Some(&tokens[0]), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(call(&app, "GET", "/api/v1/me", Some(&tokens[1]), None).await.0, StatusCode::UNAUTHORIZED);
    let mine = me["id"].as_str().unwrap();
    assert_eq!(call(&app, "DELETE", &format!("/api/v1/me/sessions/{mine}"), Some(&tokens[0]), None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, "DELETE", "/api/v1/me/sessions/zzzz", Some(&tokens[0]), None).await.0, StatusCode::BAD_REQUEST);
    // Чужую сессию не закрыть: другой пользователь не видит и не находит её.
    let other = signup(&app, "other").await;
    let (s, _) = call(&app, "DELETE", &format!("/api/v1/me/sessions/{}", list.iter().find(|x| x["user_agent"] == "Safari на планшете").unwrap()["id"].as_str().unwrap()), Some(&other), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Выйти везде, кроме этого устройства.
    let (_, v) = call(&app, "DELETE", "/api/v1/me/sessions/others", Some(&tokens[0]), None).await;
    assert_eq!(v["closed"], 2);
    assert_eq!(call(&app, "GET", "/api/v1/me", Some(&tokens[2]), None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, "GET", "/api/v1/me", Some(&tokens[0]), None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn old_osint_results_and_findings_expire() {
    let st = state().await;
    let app = tip_core::build_app(st.clone(), "frontend/dist");
    let (_admin, inv, _citizen) = three_roles(&app).await;
    let body = json!({ "title": "x", "indicators": [{ "type": "phone", "value": "+77001112233" }] });
    call(&app, "POST", "/api/v1/incidents", Some(&inv), Some(body)).await;
    let items = json!({ "items": [
        { "source": "ct", "type": "domain", "value": "old-new.test" },
        { "source": "ct", "type": "domain", "value": "fresh.test" },
        { "source": "ct", "type": "domain", "value": "old-rejected.test" } ] });
    internal(&app, "POST", "/api/v1/internal/findings", "test-token", Some(items)).await;
    let (_, v) = call(&app, "GET", "/api/v1/findings", Some(&inv), None).await;
    let id_of = |name: &str| v["findings"].as_array().unwrap().iter().find(|f| f["value"] == name).unwrap()["id"].as_i64().unwrap();
    call(&app, "POST", "/api/v1/findings/reject", Some(&inv), Some(json!({ "ids": [id_of("old-rejected.test")] }))).await;
    // Состарим записи прямо в базе: сведения OSINT о номере и две находки — на 400 дней.
    for sql in [
        "INSERT INTO indicator_osint (type, value, offline, offline_at) VALUES ('phone', '+77001112233', '{}', now() - interval '400 days')",
        "INSERT INTO indicator_osint (type, value, offline, offline_at) VALUES ('email', 'fresh@x.test', '{}', now())",
        "UPDATE findings SET last_seen = now() - interval '400 days' WHERE value = 'old-new.test'",
        "UPDATE findings SET reviewed_at = now() - interval '400 days' WHERE value = 'old-rejected.test'",
    ] {
        sqlx::query(sql).execute(st.db()).await.unwrap();
    }

    // Без срока хранения ничего не удаляется.
    assert_eq!(tip_core::retention_tick(&st).await.unwrap(), (0, 0, 0));
    let st = st.with_retention_days(365);
    let (osint, _, findings) = tip_core::retention_tick(&st).await.unwrap();
    assert_eq!((osint, findings), (1, 2), "старые сведения и находки удалены, свежая находка осталась");
    let (_, v) = call(&app, "GET", "/api/v1/findings", Some(&inv), None).await;
    assert_eq!(v["findings"][0]["value"], "fresh.test");
    let (_, v) = call(&app, "GET", "/api/v1/audit", Some(&_admin), None).await;
    assert!(v["entries"].as_array().unwrap().iter().any(|e| e["action"] == "retention"));
}

#[tokio::test]
async fn telegram_links_events_and_failures_are_isolated() {
    use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
    let updates = Arc::new(Mutex::new(json!([])));
    let sent = Arc::new(Mutex::new(Vec::<Value>::new()));
    let fail = Arc::new(AtomicBool::new(false));
    let (u, s, f) = (updates.clone(), sent.clone(), fail.clone());
    let stub = Router::new()
        .route("/bottest/getUpdates", axum::routing::post(move || { let u = u.clone(); async move {
            axum::Json(json!({ "ok": true, "result": *u.lock().unwrap() }))
        }}))
        .route("/bottest/sendMessage", axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
            let (s, f) = (s.clone(), f.clone()); async move {
                s.lock().unwrap().push(body);
                axum::Json(json!({ "ok": !f.load(Ordering::SeqCst), "result": {} }))
            }
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, stub).await.unwrap() });
    let st = state().await.with_telegram("test".into(), url, "https://tip.example".into());
    let app = tip_core::build_app(st.clone(), "frontend/dist");
    let admin = signup(&app, "admin").await;
    let plain = signup(&app, "plain").await;
    assert_eq!(call(&app, "PATCH", "/api/v1/settings/telegram", Some(&plain), Some(json!({"enabled": true}))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "PATCH", "/api/v1/settings/telegram", Some(&admin), Some(json!({"enabled": true}))).await.0, StatusCode::OK);
    call(&app, "POST", "/api/v1/requests", Some(&plain), Some(json!({"title": "секретное имя"}))).await;
    tip_core::telegram_tick(&st).await.unwrap();
    assert!(sent.lock().unwrap().is_empty(), "без привязки отправки нет");
    let (_, old) = call(&app, "POST", "/api/v1/me/telegram", Some(&admin), None).await;
    let (_, code) = call(&app, "POST", "/api/v1/me/telegram", Some(&admin), None).await;
    let msg = |id, code: &Value, kind| json!({"update_id": id, "message": {"chat": {"id": 123, "type": kind}, "from": {"id": 123}, "text": code}});
    *updates.lock().unwrap() = json!([msg(1, &old["code"], "private"), msg(2, &code["code"], "group")]);
    tip_core::telegram_tick(&st).await.unwrap();
    assert_eq!(call(&app, "GET", "/api/v1/me/telegram", Some(&admin), None).await.1["linked"], false);
    *updates.lock().unwrap() = json!([msg(3, &code["code"], "private")]);
    tip_core::telegram_tick(&st).await.unwrap();
    assert_eq!(call(&app, "GET", "/api/v1/me/telegram", Some(&admin), None).await.1["linked"], true);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM telegram_links WHERE code_hash IS NOT NULL").fetch_one(st.db()).await.unwrap();
    assert_eq!(n, 0, "код погашен");
    call(&app, "POST", "/api/v1/requests", Some(&plain), Some(json!({"title": "секретное имя"}))).await;
    tip_core::telegram_tick(&st).await.unwrap();
    let messages = sent.lock().unwrap().clone();
    assert_eq!(messages.len(), 1);
    assert!(messages[0]["text"].as_str().unwrap().contains("Новая заявка #"));
    assert!(!messages[0].to_string().contains("секретное имя"));
    assert!(messages[0]["text"].as_str().unwrap().contains("https://tip.example/#/requests"));
    let (_, inc) = call(&app, "POST", "/api/v1/incidents", Some(&admin), Some(json!({"title": "проверка", "indicators": [{"type": "phone", "value": "+77771234567"}]}))).await;
    assert!(inc["incident_id"].is_number());
    sqlx::query("INSERT INTO findings(source, type, value) VALUES ('test', 'phone', '+77771234567')").execute(st.db()).await.unwrap();
    sqlx::query("INSERT INTO indicator_osint(type, value, mentions, mentions_at) VALUES ('phone', '+77771234567', '{\"findings\":[{\"attribute\":\"mention.phone\"}]}', now())").execute(st.db()).await.unwrap();
    tip_core::telegram_tick(&st).await.unwrap();
    assert!(sent.lock().unwrap().iter().any(|m| m["text"].as_str().unwrap().contains("совпала с базой")));
    assert!(sent.lock().unwrap().iter().any(|m| m["text"].as_str().unwrap().contains("нашёл результаты")));
    sqlx::query("INSERT INTO notifications(user_id, text, incident_id) SELECT id, 'персональные данные', 99 FROM users WHERE role = 'admin'").execute(st.db()).await.unwrap();
    fail.store(true, Ordering::SeqCst);
    assert_eq!(call(&app, "POST", "/api/v1/requests", Some(&plain), Some(json!({"title": "ещё заявка"}))).await.0, StatusCode::CREATED);
    tip_core::telegram_tick(&st).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM telegram_outbox WHERE attempts = 1").fetch_one(st.db()).await.unwrap();
    assert_eq!(n, 2, "отказ API оставляет события для повторной отправки");
    assert!(!sent.lock().unwrap().iter().any(|m| m.to_string().contains("персональные данные")));
    call(&app, "DELETE", "/api/v1/me/telegram", Some(&admin), None).await;
    *updates.lock().unwrap() = json!([msg(4, &code["code"], "private")]);
    tip_core::telegram_tick(&st).await.unwrap();
    assert_eq!(call(&app, "GET", "/api/v1/me/telegram", Some(&admin), None).await.1["linked"], false, "повтор кода не работает");
    let (_, code) = call(&app, "POST", "/api/v1/me/telegram", Some(&admin), None).await;
    sqlx::query("UPDATE telegram_links SET expires_at = now() - interval '1 second'").execute(st.db()).await.unwrap();
    *updates.lock().unwrap() = json!([msg(5, &code["code"], "private")]);
    tip_core::telegram_tick(&st).await.unwrap();
    assert_eq!(call(&app, "GET", "/api/v1/me/telegram", Some(&admin), None).await.1["linked"], false, "срок кода истёк");
    server.abort();
}

#[tokio::test]
async fn incident_pdf_includes_saved_osint_sources_dates_and_authors() {
    use std::io::Write;
    let st = state().await;
    let app = tip_core::build_app(st.clone(), "frontend/dist");
    let admin = signup(&app, "investigator").await;
    let user = signup(&app, "citizen").await;
    let (_, inc) = call(&app, "POST", "/api/v1/incidents", Some(&admin), Some(json!({"title": "Отчёт OSINT", "indicators": [
        {"type": "phone", "value": "+77771234567"}, {"type": "username", "value": "sampleuser"}, {"type": "domain", "value": "example.kz"}]}))).await;
    let id = inc["incident_id"].as_i64().unwrap();
    let url = format!("https://source.example/{}", "long-path".repeat(16));
    sqlx::query("INSERT INTO indicator_osint(type, value, mentions, mentions_at, mentions_by) SELECT 'phone', '+77771234567', $1, '2026-11-20 11:12:13+00', id FROM users WHERE username = 'investigator'")
        .bind(json!({"findings": [{"attribute": "mention.phone", "source": "TestSource", "url": url, "value": "Найдено упоминание"}]}).to_string()).execute(st.db()).await.unwrap();
    sqlx::query("INSERT INTO username_osint(username, result, checked_at) VALUES ('sampleuser', '{\"profiles\":[{\"site\":\"ProfileSource\",\"url\":\"https://profile.example/sampleuser\"}]}', '2026-11-21 10:00:00+00')").execute(st.db()).await.unwrap();
    sqlx::query("INSERT INTO indicator_osint(type, value, mentions, mentions_at) VALUES ('domain', 'example.kz', '{\"findings\":[{\"attribute\":\"archive.url\",\"source\":\"archive.urx\",\"url\":\"https://archive.example/site\",\"value\":\"История сайта\"}]}', now())").execute(st.db()).await.unwrap();
    sqlx::query("INSERT INTO findings(source, type, value, source_url) VALUES ('feed:test', 'domain', 'example.kz', 'https://collector.example/item')").execute(st.db()).await.unwrap();
    let path = format!("/api/v1/incidents/{id}/report.pdf");
    let (status, _, pdf) = call_raw(&app, "GET", &path, &admin, "text/plain", String::new()).await;
    assert_eq!(status, StatusCode::OK);
    let mut child = std::process::Command::new("pdftotext").args(["-raw", "-", "-"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().expect("для проверки PDF нужен poppler-utils");
    child.stdin.take().unwrap().write_all(&pdf).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    for expected in [&url, "2026-11-20", "investigator", "ProfileSource", "archive.urx", "https://collector.example/item", "Совпадение не доказывает принадлежность"] {
        let expected: String = expected.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(compact.contains(&expected), "в PDF нет {expected}");
    }
    assert_eq!(call_raw(&app, "GET", &path, &user, "text/plain", String::new()).await.0, StatusCode::FORBIDDEN);
}
