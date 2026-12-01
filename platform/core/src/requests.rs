use super::*;

// ---------- заявки ----------

#[derive(Deserialize)]
pub(crate) struct RequestIn {
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) indicators: Vec<IndicatorIn>,
}

/// Заявку на инцидент может подать любой вошедший пользователь.
pub(crate) async fn create_request(State(st): State<AppState>, user: AuthUser, ApiJson(r): ApiJson<RequestIn>) -> ApiResult {
    let title = r.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(ApiError::bad("Название: от 1 до 200 символов"));
    }
    if r.description.chars().count() > 5000 {
        return Err(ApiError::bad("Описание: не длиннее 5000 символов"));
    }
    if r.indicators.len() > 20 {
        return Err(ApiError::bad("Не больше 20 индикаторов в заявке"));
    }
    let items = prepare(&r.indicators)?;
    let stored = Value::Array(items.iter().map(|(k, v)| json!({ "type": k, "value": v })).collect()).to_string();
    let mut db = st.db.acquire().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO requests (title, description, indicators, created_by) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(title)
    .bind(r.description.trim())
    .bind(stored)
    .bind(user.id)
    .fetch_one(&mut *db)
    .await?;
    audit(&mut db, Some(user.id), "request.create", &format!("#{id} {title}")).await;
    created(json!({ "success": true, "request_id": id }))
}

pub(crate) type RequestRow = (
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<i64>,
    String,
);

pub(crate) async fn list_requests(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    // Пользователь видит только свои заявки.
    let only_author: Option<i64> = if user.is_staff() { None } else { Some(user.id) };
    let rows: Vec<RequestRow> = sqlx::query_as(&format!(
        "SELECT r.id, r.title, r.description, r.indicators, r.status, {created}, a.username,
                rv.username, {reviewed}, r.incident_id, r.comment
         FROM requests r JOIN users a ON a.id = r.created_by
         LEFT JOIN users rv ON rv.id = r.reviewed_by
         WHERE $1::bigint IS NULL OR r.created_by = $1
         ORDER BY (r.status = 'pending') DESC, r.id DESC LIMIT 500",
        created = ts("r.created_at"),
        reviewed = ts("r.reviewed_at")
    ))
    .bind(only_author)
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, description, indicators, status, created_at, author, reviewer, reviewed_at, incident_id, comment)| {
            let indicators: Value = serde_json::from_str(&indicators).unwrap_or_else(|_| Value::Array(vec![]));
            json!({
                "id": id, "title": title, "description": description, "indicators": indicators,
                "status": status, "created_at": created_at, "author": author, "reviewer": reviewer,
                "reviewed_at": reviewed_at, "incident_id": incident_id, "comment": comment,
            })
        })
        .collect();
    ok(json!({ "success": true, "requests": rows }))
}

pub(crate) fn already_reviewed() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "conflict", "Заявка уже рассмотрена")
}

/// Следователь принимает заявку: из неё создаётся инцидент.
pub(crate) async fn accept_request(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_staff()?;
    let row: Option<(String, String, String, String, i64)> =
        sqlx::query_as("SELECT title, description, indicators, status, created_by FROM requests WHERE id = $1")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let (title, description, stored, status, author) = row.ok_or_else(|| ApiError::not_found("Заявка"))?;
    if status != "pending" {
        return Err(already_reviewed());
    }
    let parsed: Vec<IndicatorIn> = serde_json::from_str(&stored).unwrap_or_default();
    let items = prepare(&parsed)?;
    let hashes = hash_indicators(&st, &items).await;

    let mut tx = st.db.begin().await?;
    // Статус меняем первым: если заявку успели рассмотреть, второй инцидент не создаётся.
    let n = sqlx::query(
        "UPDATE requests SET status = 'accepted', reviewed_by = $1, reviewed_at = now()
         WHERE id = $2 AND status = 'pending'",
    )
    .bind(user.id)
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(already_reviewed());
    }
    let incident_id: i64 = sqlx::query_scalar(
        "INSERT INTO incidents (title, description, created_by, request_id) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(&title)
    .bind(&description)
    .bind(user.id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    for ((kind, value), hash) in items.iter().zip(&hashes) {
        insert_indicator(&mut tx, incident_id, kind, value, hash).await?;
    }
    sqlx::query("UPDATE requests SET incident_id = $1 WHERE id = $2")
        .bind(incident_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    event(&mut tx, incident_id, Some(user.id), "created", &format!("по заявке #{id}")).await?;
    notify(&mut tx, Some(author), user.id, &format!("Ваша заявка #{id} принята: создан инцидент #{incident_id}"), Some(incident_id)).await?;
    audit(&mut tx, Some(user.id), "request.accept", &format!("заявка #{id} -> инцидент #{incident_id}")).await;
    tx.commit().await?;
    ok(json!({ "success": true, "incident_id": incident_id }))
}

#[derive(Deserialize)]
pub(crate) struct RejectIn {
    #[serde(default)]
    pub(crate) comment: String,
}

pub(crate) async fn reject_request(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(r): ApiJson<RejectIn>,
) -> ApiResult {
    user.require_staff()?;
    if r.comment.chars().count() > 1000 {
        return Err(ApiError::bad("Комментарий: не длиннее 1000 символов"));
    }
    let mut db = st.db.acquire().await?;
    let author: Option<i64> = sqlx::query_scalar("SELECT created_by FROM requests WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *db)
        .await?;
    let author = author.ok_or_else(|| ApiError::not_found("Заявка"))?;
    let n = sqlx::query(
        "UPDATE requests SET status = 'rejected', reviewed_by = $1, reviewed_at = now(), comment = $2
         WHERE id = $3 AND status = 'pending'",
    )
    .bind(user.id)
    .bind(r.comment.trim())
    .bind(id)
    .execute(&mut *db)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(already_reviewed());
    }
    notify(&mut db, Some(author), user.id, &format!("Ваша заявка #{id} отклонена"), None).await?;
    audit(&mut db, Some(user.id), "request.reject", &format!("заявка #{id}")).await;
    ok(json!({ "success": true }))
}

