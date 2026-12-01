use super::*;

// ---------- инциденты ----------

#[derive(Deserialize)]
pub(crate) struct IncidentIn {
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) indicators: Vec<IndicatorIn>,
}

pub(crate) async fn list_incidents(State(st): State<AppState>, _user: AuthUser) -> ApiResult {
    type Row = (i64, String, String, String, String, i64, i64, String, Option<String>, Option<String>, Vec<String>, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT i.id, i.title, i.status, {created}, u.username,
                (SELECT COUNT(*) FROM indicators x WHERE x.incident_id = i.id),
                (SELECT COUNT(DISTINCT b.incident_id) FROM indicators a
                   JOIN indicators b ON b.type = a.type AND b.value = a.value
                                    AND b.incident_id <> a.incident_id
                  WHERE a.incident_id = i.id),
                i.priority, au.username, to_char(i.due_date, 'YYYY-MM-DD'), i.tags, i.merged_into
         FROM incidents i JOIN users u ON u.id = i.created_by
         LEFT JOIN users au ON au.id = i.assignee_id
         ORDER BY i.id DESC",
        created = ts("i.created_at")
    ))
    .fetch_all(&st.db)
    .await?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, status, created_at, created_by, indicators, matches, priority, assignee, due_date, tags, merged_into)| {
            json!({
                "id": id, "title": title, "status": status, "created_at": created_at,
                "created_by": created_by, "indicator_count": indicators, "match_count": matches,
                "priority": priority, "assignee": assignee, "due_date": due_date, "tags": tags,
                "merged_into": merged_into,
            })
        })
        .collect();
    ok(json!({ "success": true, "incidents": rows }))
}

pub(crate) async fn create_incident(
    State(st): State<AppState>,
    user: AuthUser,
    ApiJson(inc): ApiJson<IncidentIn>,
) -> ApiResult {
    user.require_staff()?;
    let title = inc.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(ApiError::bad("Название: от 1 до 200 символов"));
    }
    if inc.indicators.len() > 100 {
        return Err(ApiError::bad("Не больше 100 индикаторов за раз"));
    }
    let items = prepare(&inc.indicators)?;
    let hashes = hash_indicators(&st, &items).await;
    let mut tx = st.db.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO incidents (title, description, created_by) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(title)
    .bind(inc.description.trim())
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await?;
    for ((kind, value), hash) in items.iter().zip(&hashes) {
        insert_indicator(&mut tx, id, kind, value, hash).await?;
    }
    event(&mut tx, id, Some(user.id), "created", "").await?;
    audit(&mut tx, Some(user.id), "incident.create", &format!("#{id} {title}")).await;
    tx.commit().await?;
    created(json!({ "success": true, "incident_id": id }))
}

pub(crate) async fn incident_exists(c: &mut PgConnection, id: i64) -> Result<(), ApiError> {
    let found: Option<i64> = sqlx::query_scalar("SELECT id FROM incidents WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *c)
        .await?;
    found.map(|_| ()).ok_or_else(|| ApiError::not_found("Инцидент"))
}

/// Запасной поиск внутри ядра: только точные совпадения. Работает, когда
/// Search Service не подключён или не отвечает.
pub(crate) async fn find_matches(db: &PgPool, id: i64) -> Result<Vec<Value>, ApiError> {
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT b.incident_id, inc.title, a.type, a.value
         FROM indicators a
         JOIN indicators b ON b.type = a.type AND b.value = a.value
                          AND b.incident_id <> a.incident_id
         JOIN incidents inc ON inc.id = b.incident_id
         WHERE a.incident_id = $1
         ORDER BY b.incident_id",
    )
    .bind(id)
    .fetch_all(db)
    .await?;
    let mut grouped: BTreeMap<i64, (String, Vec<Value>)> = BTreeMap::new();
    for (other, title, kind, value) in rows {
        grouped
            .entry(other)
            .or_insert_with(|| (title, Vec::new()))
            .1
            .push(json!({ "type": kind, "value": value, "matched": value, "reason": "exact" }));
    }
    Ok(grouped
        .into_iter()
        .map(|(other, (title, shared))| {
            json!({ "incident_id": other, "title": title, "confidence": 1.0, "shared": shared })
        })
        .collect())
}

pub(crate) type IncidentRow = (
    i64, String, String, String, String, String, Option<i64>,
    String, Option<i64>, Option<String>, Option<String>, Vec<String>, Option<i64>,
);

/// Карточка инцидента и его лента (события и комментарии по порядку).
pub(crate) async fn load_incident(db: &PgPool, id: i64) -> Result<(Value, Vec<Value>), ApiError> {
    let row: Option<IncidentRow> = sqlx::query_as(&format!(
        "SELECT i.id, i.title, i.description, i.status, {created}, u.username, i.request_id,
                i.priority, i.assignee_id, au.username, to_char(i.due_date, 'YYYY-MM-DD'), i.tags, i.merged_into
         FROM incidents i JOIN users u ON u.id = i.created_by
         LEFT JOIN users au ON au.id = i.assignee_id WHERE i.id = $1",
        created = ts("i.created_at")
    ))
    .bind(id)
    .fetch_optional(db)
    .await?;
    let (iid, title, description, status, created_at, created_by, request_id, priority, assignee_id, assignee, due_date, tags, merged_into) =
        row.ok_or_else(|| ApiError::not_found("Инцидент"))?;
    let incident = json!({
        "id": iid, "title": title, "description": description, "status": status,
        "created_at": created_at, "created_by": created_by, "request_id": request_id,
        "priority": priority,
        "assignee": assignee.map(|name| json!({ "id": assignee_id, "username": name })),
        "due_date": due_date, "tags": tags, "merged_into": merged_into,
    });
    let rows: Vec<(i64, String, String, String, Option<String>)> = sqlx::query_as(&format!(
        "SELECT e.id, e.kind, e.body, {created}, u.username
         FROM incident_events e LEFT JOIN users u ON u.id = e.user_id
         WHERE e.incident_id = $1 ORDER BY e.id",
        created = ts("e.created_at")
    ))
    .bind(id)
    .fetch_all(db)
    .await?;
    let timeline = rows
        .into_iter()
        .map(|(id, kind, body, created_at, user)| {
            json!({ "id": id, "kind": kind, "body": body, "created_at": created_at, "user": user })
        })
        .collect();
    Ok((incident, timeline))
}

pub(crate) async fn get_incident(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    let mut view = incident_view(&st, id).await?;
    if !user.is_staff() {
        redact_for_public(&mut view);
    }
    ok(view)
}

/// Вид карточки для обычного пользователя: без описания, ленты, отпечатков и
/// подробностей связей; значения индикаторов скрыты частично.
pub(crate) fn redact_for_public(view: &mut Value) {
    view["restricted"] = json!(true);
    view["incident"]["description"] = json!("");
    if let Some(list) = view["indicators"].as_array_mut() {
        for i in list {
            let masked = mask(i["type"].as_str().unwrap_or(""), i["value"].as_str().unwrap_or(""));
            i["value"] = json!(masked);
            // Отпечаток тоже прячем: по нему номер телефона подбирается перебором.
            i["sha256"] = json!("");
        }
    }
    let count = view["matches"].as_array().map_or(0, Vec::len);
    view["match_count"] = json!(count);
    view["matches"] = json!([]);
    view["timeline"] = json!([]);
    if view["threat"].is_object() {
        view["threat"]["reasons"] = json!([]);
    }
}

/// Всё об инциденте: карточка, индикаторы, возможные связи, сеть, лента.
pub(crate) async fn incident_view(st: &AppState, id: i64) -> Result<Value, ApiError> {
    let (incident, timeline) = load_incident(&st.db, id).await?;

    let rows: Vec<(i64, String, String, String)> =
        sqlx::query_as("SELECT id, type, value, hash FROM indicators WHERE incident_id = $1 ORDER BY id")
            .bind(id)
            .fetch_all(&st.db)
            .await?;
    let indicators: Vec<Value> = rows
        .into_iter()
        .map(|(id, kind, value, hash)| json!({ "id": id, "type": kind, "value": value, "sha256": hash }))
        .collect();

    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT x.incident_id, x.type, x.value, inc.title
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         WHERE x.incident_id <> $1 ORDER BY x.id DESC LIMIT $2",
    )
    .bind(id)
    .bind(MAX_CANDIDATES)
    .fetch_all(&st.db)
    .await?;
    let mut titles: HashMap<i64, String> = HashMap::new();
    let mut candidates = Vec::with_capacity(rows.len());
    for (other, kind, value, title) in rows {
        titles.insert(other, title);
        candidates.push(json!({ "incident_id": other, "type": kind, "value": value }));
    }

    let mut found = None;
    if !indicators.is_empty() && !candidates.is_empty() {
        let body = json!({
            "incident_id": id,
            "indicators": indicators.iter().map(|i| json!({ "type": i["type"], "value": i["value"] })).collect::<Vec<_>>(),
            "candidates": candidates,
        });
        if let Some(v) = call_service(st, "search-service", "/search/matches", &body).await {
            if let Some(list) = v["matches"].as_array() {
                // Названия инцидентов знает только ядро: добавляем их к ответу сервиса.
                found = Some(
                    list.iter()
                        .filter_map(|m| {
                            let other = m["incident_id"].as_i64()?;
                            let title = titles.get(&other)?;
                            Some(json!({
                                "incident_id": other,
                                "title": title,
                                "confidence": m["confidence"],
                                "shared": m["shared"],
                            }))
                        })
                        .collect::<Vec<_>>(),
                );
            }
        }
    }
    let (matches, source) = match found {
        Some(m) => (m, "search-service"),
        None => (find_matches(&st.db, id).await?, "core"),
    };
    // Сеть, в которую входит инцидент (если в ней больше одного инцидента).
    let analysis = analysis(st).await?;
    let network = analysis.network_of.get(&id).and_then(|net| {
        let size = analysis.clusters.iter().find(|c| c.id == *net)?.incidents.len();
        (size > 1).then(|| json!({ "id": net, "incidents": size }))
    });

    // Оценка угрозы по правилам (Analyzer Service). Сервиса нет — оценки нет.
    let hosts: Vec<String> = indicators.iter().filter_map(|i| host_of(i["type"].as_str()?, i["value"].as_str()?)).collect();
    let known = load_enrichments(&st.db, &hosts).await?;
    let case = json!({
        "title": incident["title"],
        "description": incident["description"],
        "indicators": indicators.iter().map(|i| json!({ "type": i["type"], "value": i["value"] })).collect::<Vec<_>>(),
        "matches": matches.iter().map(|m| json!({ "confidence": m["confidence"] })).collect::<Vec<_>>(),
        "network_size": network.as_ref().map(|n| n["incidents"].clone()),
        "enrichments": known,
    });
    let threat = call_service(st, "analyzer-service", "/threat/score", &case)
        .await
        .map(|v| json!({ "score": v["score"], "level": v["level"], "reasons": v["reasons"] }));
    Ok(json!({
        "success": true,
        "incident": incident,
        "indicators": indicators,
        "matches": matches,
        "matches_source": source,
        "network": network,
        "timeline": timeline,
        "threat": threat,
    }))
}

#[derive(Deserialize)]
pub(crate) struct IncidentPatch {
    pub(crate) title: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) status: Option<String>,
    pub(crate) priority: Option<String>,
    pub(crate) tags: Option<Vec<String>>,
    /// null снимает назначение.
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) assignee_id: Option<Option<i64>>,
    /// «2026-12-31» или null, чтобы убрать срок.
    #[serde(default, deserialize_with = "nullable")]
    pub(crate) due_date: Option<Option<String>>,
}

/// Правка инцидента: название, описание, статус, приоритет, теги, следователь, срок —
/// любое сочетание. Каждое изменение попадает в ленту инцидента.
pub(crate) async fn update_incident(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(p): ApiJson<IncidentPatch>,
) -> ApiResult {
    user.require_staff()?;
    let title = p.title.as_deref().map(str::trim);
    if let Some(t) = title {
        if t.is_empty() || t.chars().count() > 200 {
            return Err(ApiError::bad("Название: от 1 до 200 символов"));
        }
    }
    if let Some(s) = p.status.as_deref() {
        if s != "open" && s != "closed" {
            return Err(ApiError::bad("Статус: open или closed"));
        }
    }
    if let Some(pr) = p.priority.as_deref() {
        if !PRIORITIES.contains(&pr) {
            return Err(ApiError::bad(format!("Приоритет: {}", PRIORITIES.join(", "))));
        }
    }
    if let Some(Some(d)) = &p.due_date {
        if !valid_date(d) {
            return Err(ApiError::bad("Срок: дата в виде ГГГГ-ММ-ДД"));
        }
    }
    let tags = p.tags.as_deref().map(clean_tags).transpose()?;

    let mut tx = st.db.begin().await?;
    incident_exists(&mut tx, id).await?;
    let mut changed = Vec::new();
    if let Some(t) = title {
        sqlx::query("UPDATE incidents SET title = $1 WHERE id = $2").bind(t).bind(id).execute(&mut *tx).await?;
        event(&mut tx, id, Some(user.id), "title", t).await?;
        changed.push("название".to_string());
    }
    if let Some(d) = p.description.as_deref() {
        sqlx::query("UPDATE incidents SET description = $1 WHERE id = $2")
            .bind(d.trim())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        event(&mut tx, id, Some(user.id), "description", "").await?;
        changed.push("описание".to_string());
    }
    if let Some(s) = p.status.as_deref() {
        let n = sqlx::query("UPDATE incidents SET status = $1 WHERE id = $2 AND status <> $1")
            .bind(s)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n > 0 {
            event(&mut tx, id, Some(user.id), "status", s).await?;
            changed.push(format!("статус -> {s}"));
        }
    }
    if let Some(pr) = p.priority.as_deref() {
        let n = sqlx::query("UPDATE incidents SET priority = $1 WHERE id = $2 AND priority <> $1")
            .bind(pr)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n > 0 {
            event(&mut tx, id, Some(user.id), "priority", pr).await?;
            changed.push(format!("приоритет -> {pr}"));
        }
    }
    if let Some(tags) = &tags {
        sqlx::query("UPDATE incidents SET tags = $1 WHERE id = $2").bind(tags).bind(id).execute(&mut *tx).await?;
        event(&mut tx, id, Some(user.id), "tags", &tags.join(", ")).await?;
        changed.push("теги".to_string());
    }
    if let Some(due) = &p.due_date {
        sqlx::query("UPDATE incidents SET due_date = $1::date WHERE id = $2")
            .bind(due.as_deref())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        event(&mut tx, id, Some(user.id), "due_date", due.as_deref().unwrap_or("")).await?;
        changed.push("срок".to_string());
    }
    if let Some(assignee) = p.assignee_id {
        let name: Option<String> = match assignee {
            Some(uid) => {
                // Вести инцидент может только следователь или администратор.
                let found: Option<String> = sqlx::query_scalar(
                    "SELECT username FROM users WHERE id = $1 AND role IN ('admin', 'investigator')",
                )
                .bind(uid)
                .fetch_optional(&mut *tx)
                .await?;
                Some(found.ok_or_else(|| ApiError::bad("Назначить можно только следователя или администратора"))?)
            }
            None => None,
        };
        sqlx::query("UPDATE incidents SET assignee_id = $1 WHERE id = $2").bind(assignee).bind(id).execute(&mut *tx).await?;
        event(&mut tx, id, Some(user.id), "assignee", name.as_deref().unwrap_or("")).await?;
        notify(&mut tx, assignee, user.id, &format!("Вам назначен инцидент #{id}"), Some(id)).await?;
        changed.push(format!("следователь -> {}", name.as_deref().unwrap_or("никто")));
    }
    if !changed.is_empty() {
        audit(&mut tx, Some(user.id), "incident.update", &format!("#{id}: {}", changed.join(", "))).await;
    }
    tx.commit().await?;
    ok(json!({ "success": true }))
}

#[derive(Deserialize)]
pub(crate) struct CommentIn {
    pub(crate) body: String,
}

pub(crate) async fn add_comment(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(c): ApiJson<CommentIn>,
) -> ApiResult {
    user.require_staff()?;
    let body = c.body.trim();
    if body.is_empty() || body.chars().count() > 5000 {
        return Err(ApiError::bad("Комментарий: от 1 до 5000 символов"));
    }
    let mut tx = st.db.begin().await?;
    let row: Option<(Option<i64>, i64)> = sqlx::query_as("SELECT assignee_id, created_by FROM incidents WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    let (assignee, creator) = row.ok_or_else(|| ApiError::not_found("Инцидент"))?;
    event(&mut tx, id, Some(user.id), "comment", body).await?;
    // О комментарии узнаёт тот, кто ведёт инцидент; если никто не ведёт — тот, кто его завёл.
    let text = format!("{} оставил комментарий к инциденту #{id}", user.username);
    notify(&mut tx, assignee.or(Some(creator)), user.id, &text, Some(id)).await?;
    tx.commit().await?;
    created(json!({ "success": true }))
}

#[derive(Deserialize)]
pub(crate) struct MergeIn {
    pub(crate) into: i64,
}

/// Объединение дублей: индикаторы переезжают в основной инцидент, а этот
/// закрывается с пометкой, куда он влит.
pub(crate) async fn merge_incident(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(m): ApiJson<MergeIn>,
) -> ApiResult {
    user.require_staff()?;
    if m.into == id {
        return Err(ApiError::bad("Нельзя объединить инцидент с самим собой"));
    }
    let mut tx = st.db.begin().await?;
    incident_exists(&mut tx, id).await?;
    let target: Option<Option<i64>> = sqlx::query_scalar("SELECT merged_into FROM incidents WHERE id = $1")
        .bind(m.into)
        .fetch_optional(&mut *tx)
        .await?;
    match target {
        None => return Err(ApiError::not_found("Основной инцидент")),
        Some(Some(_)) => return Err(ApiError::bad("Основной инцидент сам влит в другой")),
        Some(None) => {}
    }
    let already: Option<i64> = sqlx::query_scalar("SELECT merged_into FROM incidents WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if already.is_some() {
        return Err(ApiError::new(StatusCode::CONFLICT, "conflict", "Инцидент уже объединён с другим"));
    }
    let moved = sqlx::query(
        "INSERT INTO indicators (incident_id, type, value, hash)
         SELECT $1, type, value, hash FROM indicators WHERE incident_id = $2
         ON CONFLICT (incident_id, type, value) DO NOTHING",
    )
    .bind(m.into)
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query("DELETE FROM indicators WHERE incident_id = $1").bind(id).execute(&mut *tx).await?;
    sqlx::query("UPDATE incidents SET status = 'closed', merged_into = $1 WHERE id = $2")
        .bind(m.into)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    event(&mut tx, id, Some(user.id), "merged_into", &m.into.to_string()).await?;
    event(&mut tx, m.into, Some(user.id), "merged_from", &id.to_string()).await?;
    audit(&mut tx, Some(user.id), "incident.merge", &format!("#{id} -> #{}", m.into)).await;
    tx.commit().await?;
    ok(json!({ "success": true, "into": m.into, "indicators_moved": moved }))
}

/// Кого можно назначить на инцидент: следователи и администраторы.
pub(crate) async fn list_staff(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_staff()?;
    let rows: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT id, username, role FROM users WHERE role IN ('admin', 'investigator') ORDER BY username")
            .fetch_all(&st.db)
            .await?;
    let staff: Vec<Value> = rows.into_iter().map(|(id, username, role)| json!({ "id": id, "username": username, "role": role })).collect();
    ok(json!({ "success": true, "staff": staff }))
}

