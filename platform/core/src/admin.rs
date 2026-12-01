use super::*;

// ---------- пользователи (только администратор) ----------

pub(crate) async fn list_users(State(st): State<AppState>, user: AuthUser) -> ApiResult {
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
pub(crate) struct RoleIn {
    pub(crate) role: String,
}

pub(crate) async fn set_role(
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

