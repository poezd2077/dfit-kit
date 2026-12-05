use super::*;

// ---------- авторизация ----------

/// Значение куки сессии из заголовка Cookie.
pub(crate) fn session_cookie_value(headers: &HeaderMap) -> Option<String> {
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
    pub(crate) id: i64,
    pub(crate) username: String,
    pub(crate) email: Option<String>,
    pub(crate) role: String,
    pub(crate) token_hash: String,
    pub(crate) permissions: BTreeSet<String>,
    pub(crate) permissions_revision: i64,
    pub(crate) incident_scope:RecordScope,
    pub(crate) request_scope:RecordScope,
    pub(crate) department_id:Option<i64>,
    pub(crate) custom_role: Option<CustomRoleInfo>,
    pub(crate) totp_enabled: bool,
    /// Обязателен двухфакторный вход, а он не включён: доступны только профиль и включение 2FA.
    pub(crate) must_enroll_2fa: bool,
}

impl AuthUser {
    pub(crate) fn require_admin(&self) -> Result<(), ApiError> {
        if self.role == "admin" { Ok(()) } else { Err(ApiError::forbidden()) }
    }
    /// Админ или следователь: может вести инциденты и рассматривать заявки.
    pub(crate) fn require_staff(&self) -> Result<(), ApiError> {
        if self.is_staff() { Ok(()) } else { Err(ApiError::forbidden()) }
    }
    pub(crate) fn is_staff(&self) -> bool {
        self.role == "admin" || self.role == "investigator"
    }
    pub(crate) fn json(&self) -> Value {
        json!({
            "id": self.id, "username": self.username, "email": self.email, "role": self.role,
            "incident_scope":self.incident_scope,"request_scope":self.request_scope,"department_id":self.department_id,
            "custom_role": self.custom_role, "permissions": self.permissions, "permissions_revision": self.permissions_revision,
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
        let row: Option<(i64, String, String, Option<String>, bool, i64, sqlx::types::Json<BTreeMap<String,bool>>,Option<i64>,Option<String>,Option<i64>,Option<Vec<String>>,Option<String>,Option<String>,Option<i64>)> = sqlx::query_as(&format!(
            "SELECT u.id, u.username, u.role, u.email, u.totp_enabled, u.permissions_revision, COALESCE(p.overrides,'{{}}'::jsonb),r.id,r.name,r.revision,r.permissions,p.incident_scope,p.request_scope,u.department_id FROM sessions s
             JOIN users u ON u.id = s.user_id LEFT JOIN user_permission_settings p ON p.user_id=u.id LEFT JOIN custom_roles r ON r.id=u.custom_role_id
             WHERE s.token_hash = $1 AND s.expires_at > {NOW_EPOCH}"
        ))
        .bind(&token_hash)
        .fetch_optional(&state.db)
        .await?;
        let (id, username, role, email, totp_enabled, permissions_revision, sqlx::types::Json(overrides),rid,rname,rrevision,custom_permissions,inc_scope,req_scope,department_id) = row.ok_or_else(ApiError::unauthorized)?;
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
        let mut permissions=effective_permissions_with_role(&role,&overrides,custom_permissions.as_deref());
        let custom_role=rid.map(|id|CustomRoleInfo{id,name:rname.unwrap_or_default(),revision:rrevision.unwrap_or(0)});
        let incident_scope=if role=="admin" {RecordScope::All}else{RecordScope::parse(inc_scope.as_deref(),RecordScope::All)?};
        let request_scope=if role=="admin" {RecordScope::All}else if role=="user" {RecordScope::Own}else{RecordScope::parse(req_scope.as_deref(),RecordScope::All)?};
        limit_scope_permissions(&mut permissions,incident_scope,request_scope);
        let user=AuthUser { id, username, email, role, token_hash, totp_enabled, must_enroll_2fa, permissions, permissions_revision, custom_role,incident_scope,request_scope,department_id };
        user.enforce_route(parts.method.as_str(),parts.uri.path())?;
        user.authorize_records(state,parts.uri.path()).await?;
        Ok(user)
    }
}

#[derive(Deserialize)]
pub(crate) struct Credentials {
    pub(crate) username: String,
    pub(crate) password: String,
    /// Шестизначный код из приложения, если включён двухфакторный вход.
    #[serde(default)]
    pub(crate) code: String,
    /// «Запомнить меня»: кука на SESSION_DAYS дней, иначе — до закрытия браузера.
    #[serde(default = "yes")]
    pub(crate) remember: bool,
}

pub(crate) fn yes() -> bool {
    true
}

/// Адрес клиента: за прокси — из X-Forwarded-For, иначе адрес соединения.
pub(crate) fn client_address(st: &AppState, parts: &Parts) -> Option<String> {
    if st.trust_proxy {
        if let Some(v) = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = v.split(',').next().map(str::trim).filter(|x| !x.is_empty()) {
                return Some(first.to_string());
            }
        }
    }
    parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string())
}

pub(crate) fn too_many(minutes: u64) -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too_many_attempts",
        format!("Слишком много неудачных попыток входа. Попробуйте через {minutes} мин."),
    )
}

pub(crate) fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash)
        .map(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
        .unwrap_or(false)
}

// ---------- двухфакторный вход (TOTP, RFC 6238) ----------

pub(crate) const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub(crate) fn base32_encode(bytes: &[u8]) -> String {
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

pub(crate) fn base32_decode(text: &str) -> Option<Vec<u8>> {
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
pub(crate) fn totp_matches(secret: &str, code: &str, last_step: i64) -> Option<i64> {
    let code = code.trim().replace(' ', "");
    let now = totp_step_now();
    [now.saturating_sub(1), now, now + 1]
        .into_iter()
        .find(|step| (*step as i64) > last_step && totp_code(secret, *step).as_deref() == Some(code.as_str()))
        .map(|s| s as i64)
}

#[derive(Deserialize)]
pub(crate) struct RegisterIn {
    pub(crate) username: String,
    pub(crate) email: String,
    pub(crate) password: String,
}

pub(crate) async fn register(State(st): State<AppState>, parts: Parts, ApiJson(c): ApiJson<RegisterIn>) -> ApiResult {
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

pub(crate) async fn login(State(st): State<AppState>, parts: Parts, ApiJson(c): ApiJson<Credentials>) -> ApiResult {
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
        let consumed = sqlx::query("UPDATE users SET totp_last_step = $1 WHERE id = $2 AND totp_enabled AND totp_secret = $3 AND totp_last_step < $1")
            .bind(step).bind(id).bind(&totp_secret).execute(&mut *db).await?.rows_affected();
        if consumed != 1 {
            fail(&st);
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "totp_invalid", "Неверный код из приложения"));
        }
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
pub(crate) struct PasswordChange {
    pub(crate) current: String,
    pub(crate) new: String,
}

/// Смена своего пароля. Остальные сессии закрываются, текущая остаётся.
pub(crate) async fn change_password(State(st): State<AppState>, user: AuthUser, ApiJson(p): ApiJson<PasswordChange>) -> ApiResult {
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
pub(crate) struct PasswordSet {
    pub(crate) password: String,
}

/// Администратор задаёт пользователю новый пароль (например, если тот его забыл).
/// Двухфакторный вход при этом сбрасывается: иначе потерявший телефон не войдёт.
pub(crate) async fn admin_set_password(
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
pub(crate) async fn totp_setup(State(st): State<AppState>, user: AuthUser) -> ApiResult {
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
pub(crate) struct CodeIn {
    pub(crate) code: String,
}

/// Второй шаг: пользователь доказывает, что приложение настроено, введя код.
pub(crate) async fn totp_enable(State(st): State<AppState>, user: AuthUser, ApiJson(c): ApiJson<CodeIn>) -> ApiResult {
    let mut db = st.db.acquire().await?;
    let secret: Option<String> = sqlx::query_scalar("SELECT totp_secret FROM users WHERE id = $1").bind(user.id).fetch_one(&mut *db).await?;
    let secret = secret.ok_or_else(|| ApiError::bad("Сначала получите секрет"))?;
    let step = totp_matches(&secret, &c.code, 0).ok_or_else(|| ApiError::bad("Код не подошёл. Проверьте время на телефоне."))?;
    sqlx::query("UPDATE users SET totp_enabled = true, totp_last_step = $1 WHERE id = $2").bind(step).bind(user.id).execute(&mut *db).await?;
    audit(&mut db, Some(user.id), "user.totp_on", &user.username).await;
    ok(json!({ "success": true }))
}

#[derive(Deserialize)]
pub(crate) struct PasswordOnly {
    pub(crate) password: String,
}

pub(crate) async fn totp_disable(State(st): State<AppState>, user: AuthUser, ApiJson(p): ApiJson<PasswordOnly>) -> ApiResult {
    let mut db = st.db.acquire().await?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1").bind(user.id).fetch_one(&mut *db).await?;
    if !verify_password(&p.password, &hash) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden", "Пароль неверен"));
    }
    sqlx::query("UPDATE users SET totp_enabled = false, totp_secret = NULL WHERE id = $1").bind(user.id).execute(&mut *db).await?;
    audit(&mut db, Some(user.id), "user.totp_off", &user.username).await;
    ok(json!({ "success": true }))
}

pub(crate) async fn logout(State(st): State<AppState>, user: AuthUser) -> ApiResult {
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
pub(crate) async fn version(user: AuthUser) -> ApiResult {
    user.require_permission("services.view")?;
    let v = std::env::var("TIP_VERSION").ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| "dev".into());
    ok(json!({ "success": true, "version": v }))
}

/// Мои сессии: где и когда я вошёл. Номер сессии — начало отпечатка токена (сам токен не раскрывается).
pub(crate) async fn my_sessions(State(st): State<AppState>, user: AuthUser) -> ApiResult {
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
pub(crate) async fn close_session(State(st): State<AppState>, user: AuthUser, Path(id): Path<String>) -> ApiResult {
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
pub(crate) async fn close_other_sessions(State(st): State<AppState>, user: AuthUser) -> ApiResult {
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

pub(crate) async fn me(user: AuthUser) -> ApiResult {
    ok(json!({ "success": true, "user": user.json() }))
}

