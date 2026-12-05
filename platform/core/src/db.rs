use super::*;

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

pub(crate) fn hash_password(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Внутренняя ошибка"))
}

pub(crate) async fn audit(c: &mut PgConnection, user_id: Option<i64>, action: &str, details: &str) {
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
pub(crate) async fn event(c: &mut PgConnection, incident_id: i64, user_id: Option<i64>, kind: &str, body: &str) -> Result<(), ApiError> {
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
pub(crate) async fn notify(c: &mut PgConnection, to: Option<i64>, actor: i64, text: &str, incident_id: Option<i64>,request_id:Option<i64>) -> Result<(), ApiError> {
    let Some(to) = to.filter(|u| *u != actor) else { return Ok(()) };
    sqlx::query("INSERT INTO notifications (user_id, text, incident_id,request_id) VALUES ($1, $2, $3,$4)")
        .bind(to)
        .bind(text)
        .bind(incident_id).bind(request_id)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Теги: без пробелов по краям, в нижнем регистре, без повторов, не длиннее 30 символов.
pub(crate) fn clean_tags(tags: &[String]) -> Result<Vec<String>, ApiError> {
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

pub(crate) fn valid_date(d: &str) -> bool {
    let p: Vec<&str> = d.split('-').collect();
    p.len() == 3
        && p[0].len() == 4
        && p.iter().all(|x| x.chars().all(|c| c.is_ascii_digit()))
        && matches!(p[1].parse::<u32>(), Ok(1..=12))
        && matches!(p[2].parse::<u32>(), Ok(1..=31))
}

/// Поле запроса, которое можно не прислать, прислать значение или прислать null (очистить).
pub(crate) fn nullable<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

pub(crate) fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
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

