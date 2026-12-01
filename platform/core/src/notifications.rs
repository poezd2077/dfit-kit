use super::*;

// ---------- уведомления ----------

pub(crate) async fn list_notifications(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let rows: Vec<(i64, String, Option<i64>, bool, String)> = sqlx::query_as(&format!(
        "SELECT id, text, incident_id, read_at IS NOT NULL, {created}
         FROM notifications WHERE user_id = $1 ORDER BY id DESC LIMIT 50",
        created = ts("created_at")
    ))
    .bind(user.id)
    .fetch_all(&st.db)
    .await?;
    let unread: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notifications WHERE user_id = $1 AND read_at IS NULL")
        .bind(user.id)
        .fetch_one(&st.db)
        .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, text, incident_id, read, created_at)| {
            json!({ "id": id, "text": text, "incident_id": incident_id, "read": read, "created_at": created_at })
        })
        .collect();
    ok(json!({ "success": true, "unread": unread, "items": items }))
}

pub(crate) async fn read_notifications(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    sqlx::query("UPDATE notifications SET read_at = now() WHERE user_id = $1 AND read_at IS NULL")
        .bind(user.id)
        .execute(&st.db)
        .await?;
    ok(json!({ "success": true }))
}

pub(crate) async fn delete_indicator(
    State(st): State<AppState>,
    user: AuthUser,
    Path((id, indicator_id)): Path<(i64, i64)>,
) -> ApiResult {
    user.require_staff()?;
    let mut db = st.db.acquire().await?;
    let n = sqlx::query("DELETE FROM indicators WHERE id = $1 AND incident_id = $2")
        .bind(indicator_id)
        .bind(id)
        .execute(&mut *db)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::not_found("Индикатор"));
    }
    event(&mut db, id, Some(user.id), "indicator_removed", "").await?;
    audit(&mut db, Some(user.id), "indicator.delete", &format!("#{id}")).await;
    ok(json!({ "success": true }))
}

/// Удаление инцидента целиком — только администратор.
pub(crate) async fn delete_incident(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_admin()?;
    let mut tx = st.db.begin().await?;
    incident_exists(&mut tx, id).await?;
    // Индикаторы удаляются вместе с инцидентом (ON DELETE CASCADE).
    sqlx::query("DELETE FROM incidents WHERE id = $1").bind(id).execute(&mut *tx).await?;
    audit(&mut tx, Some(user.id), "incident.delete", &format!("#{id}")).await;
    tx.commit().await?;
    ok(json!({ "success": true }))
}

pub(crate) async fn add_indicator(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(ind): ApiJson<IndicatorIn>,
) -> ApiResult {
    user.require_staff()?;
    let items = prepare(std::slice::from_ref(&ind))?;
    let hashes = hash_indicators(&st, &items).await;
    let mut db = st.db.acquire().await?;
    incident_exists(&mut db, id).await?;
    insert_indicator(&mut db, id, &items[0].0, &items[0].1, &hashes[0]).await?;
    event(&mut db, id, Some(user.id), "indicator_added", &items[0].1).await?;
    audit(&mut db, Some(user.id), "indicator.add", &format!("#{id} {}", ind.kind)).await;
    created(json!({ "success": true }))
}

