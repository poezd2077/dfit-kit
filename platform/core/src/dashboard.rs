use super::*;

// ---------- панель, поиск, страница индикатора, граф ----------

pub(crate) async fn stats(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    let mut db = st.db.acquire().await?;
    // Следователь и админ видят все заявки в очереди, пользователь — только свои.
    let only_author: Option<i64> = if user.is_staff() { None } else { Some(user.id) };
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM requests WHERE status = 'pending' AND ($1::bigint IS NULL OR created_by = $1)",
    )
    .bind(only_author)
    .fetch_one(&mut *db)
    .await?;
    let mut counts = Vec::new();
    for sql in [
        "SELECT COUNT(*) FROM incidents",
        "SELECT COUNT(*) FROM incidents WHERE status = 'open'",
        "SELECT COUNT(*) FROM (SELECT DISTINCT type, value FROM indicators) AS t",
        "SELECT COUNT(*) FROM (SELECT DISTINCT a.incident_id, b.incident_id FROM indicators a
         JOIN indicators b ON a.type = b.type AND a.value = b.value AND a.incident_id < b.incident_id) AS t",
        "SELECT COUNT(*) FROM services WHERE status = 'up'",
        "SELECT COUNT(*) FROM services",
    ] {
        counts.push(sqlx::query_scalar::<_, i64>(sql).fetch_one(&mut *db).await?);
    }
    let by_type: Vec<(String, i64)> = sqlx::query_as(
        "SELECT type, COUNT(*) FROM (SELECT DISTINCT type, value FROM indicators) AS t
         GROUP BY type ORDER BY 2 DESC, type",
    )
    .fetch_all(&mut *db)
    .await?;
    // Индикаторы, которые встречаются в нескольких инцидентах: узлы сетей.
    let top: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT type, value, COUNT(DISTINCT incident_id) FROM indicators
         GROUP BY type, value HAVING COUNT(DISTINCT incident_id) > 1
         ORDER BY 3 DESC, value LIMIT 8",
    )
    .fetch_all(&mut *db)
    .await?;
    ok(json!({
        "success": true,
        "by_type": by_type.into_iter().map(|(t, c)| json!({ "type": t, "count": c })).collect::<Vec<_>>(),
        // Самые частые индикаторы видят только следователь и администратор.
        "top_indicators": top
            .into_iter()
            .filter(|_| user.is_staff())
            .map(|(t, v, c)| json!({ "type": t, "value": v, "incidents": c }))
            .collect::<Vec<_>>(),
        "incidents": counts[0],
        "open": counts[1],
        "indicators": counts[2],
        "links": counts[3],
        "services_up": counts[4],
        "services": counts[5],
        "pending_requests": pending,
        "new_findings": if user.is_staff() {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM findings WHERE status = 'new'").fetch_one(&mut *db).await?
        } else { 0 },
    }))
}

#[derive(Deserialize)]
pub(crate) struct SearchQ {
    #[serde(default)]
    pub(crate) q: String,
}

/// Экранирует спецсимволы LIKE, чтобы «%» и «_» в запросе искались как текст.
pub(crate) fn like_pattern(q: &str) -> String {
    format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

pub(crate) async fn search(State(st): State<AppState>, user: AuthUser, Query(p): Query<SearchQ>) -> ApiResult {
    user.require_staff()?;
    let q = p.q.trim();
    if q.chars().count() < 2 {
        return ok(json!({ "success": true, "incidents": [], "indicators": [] }));
    }
    let pattern = like_pattern(q);
    let digits: String = q.chars().filter(|c| c.is_ascii_digit()).collect();
    // Телефон ищем по одним цифрам: «777 123» найдёт +7 777 123…
    let digits_pattern = if digits.len() >= 4 { format!("%{digits}%") } else { String::new() };
    let id_query = q.trim_start_matches('#').parse::<i64>().unwrap_or(-1);

    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, title, status FROM incidents
         WHERE id = $1 OR title ILIKE $2
         ORDER BY (id = $1) DESC, id DESC LIMIT 8",
    )
    .bind(id_query)
    .bind(&pattern)
    .fetch_all(&st.db)
    .await?;
    let incidents: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, status)| json!({ "id": id, "title": title, "status": status }))
        .collect();

    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT type, value, COUNT(DISTINCT incident_id) FROM indicators
         WHERE value ILIKE $1 OR (type = 'phone' AND $2 <> '' AND value LIKE $2)
         GROUP BY type, value ORDER BY 3 DESC, MAX(id) DESC LIMIT 12",
    )
    .bind(&pattern)
    .bind(&digits_pattern)
    .fetch_all(&st.db)
    .await?;
    let indicators: Vec<Value> = rows
        .into_iter()
        .map(|(kind, value, count)| json!({ "type": kind, "value": value, "incidents": count }))
        .collect();
    ok(json!({ "success": true, "incidents": incidents, "indicators": indicators }))
}

#[derive(Deserialize)]
pub(crate) struct IndicatorQ {
    #[serde(rename = "type", default)]
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) value: String,
}

pub(crate) async fn indicator_page(State(st): State<AppState>, user: AuthUser, Query(p): Query<IndicatorQ>) -> ApiResult {
    user.require_staff()?;
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(&format!(
        "SELECT inc.id, inc.title, inc.status, {created}, x.hash
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         WHERE x.type = $1 AND x.value = $2 ORDER BY inc.id DESC",
        created = ts("inc.created_at")
    ))
    .bind(&p.kind)
    .bind(&p.value)
    .fetch_all(&st.db)
    .await?;
    if rows.is_empty() {
        return Err(ApiError::not_found("Индикатор"));
    }
    let sha = rows[0].4.clone();
    let incidents: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, status, created_at, _)| {
            json!({ "id": id, "title": title, "status": status, "created_at": created_at })
        })
        .collect();
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT y.type, y.value, COUNT(DISTINCT y.incident_id)
         FROM indicators x JOIN indicators y
           ON y.incident_id = x.incident_id AND NOT (y.type = x.type AND y.value = x.value)
         WHERE x.type = $1 AND x.value = $2
         GROUP BY y.type, y.value ORDER BY 3 DESC, y.value LIMIT 50",
    )
    .bind(&p.kind)
    .bind(&p.value)
    .fetch_all(&st.db)
    .await?;
    let related: Vec<Value> = rows
        .into_iter()
        .map(|(kind, value, count)| json!({ "type": kind, "value": value, "incidents": count }))
        .collect();
    // Сохранённые сведения о домене, если следователь их уже запрашивал.
    let host = host_of(&p.kind, &p.value);
    let enrichment = match &host {
        Some(h) => load_enrichments(&st.db, std::slice::from_ref(h)).await?.get(h).cloned(),
        None => None,
    };
    let osint = match osint_target(&p.kind, &p.value) {
        Some((k, v)) => load_osint(&st.db, &k, &v).await?,
        None => None,
    };
    let username_osint = if p.kind == "username" { Some(load_username_osint(&st.db, &p.value).await?) } else { None };
    let seen_in_sources = sightings(&st.db, &p.value, host.as_deref()).await?;
    ok(json!({
        "success": true,
        "osint": osint,
        "username_osint": username_osint,
        "sightings": seen_in_sources,
        "indicator": { "type": p.kind, "value": p.value, "sha256": sha, "host": host },
        "incidents": incidents,
        "related": related,
        "enrichment": enrichment,
    }))
}

/// Граф «инцидент — индикатор» для визуализатора. Пока строит ядро по точным
/// совпадениям; позже эту работу заберёт Graph Engine.
pub(crate) async fn graph(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_staff()?;
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT x.incident_id, inc.title, inc.status, x.type, x.value
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         ORDER BY x.id DESC LIMIT $1",
    )
    .bind(MAX_GRAPH_ROWS)
    .fetch_all(&st.db)
    .await?;
    let truncated = rows.len() as i64 >= MAX_GRAPH_ROWS;
    let analysis = analysis(&st).await?;
    let mut incidents: BTreeMap<i64, Value> = BTreeMap::new();
    let mut indicators: BTreeMap<String, (String, String, i64)> = BTreeMap::new();
    let mut edges = Vec::with_capacity(rows.len());
    for (id, title, status, kind, value) in rows {
        let inc_id = format!("i:{id}");
        let ind_id = format!("x:{kind}:{value}");
        incidents.entry(id).or_insert_with(|| {
            json!({ "id": inc_id, "kind": "incident", "ref": id, "label": title, "status": status,
                    "network": analysis.network_of.get(&id) })
        });
        indicators.entry(ind_id.clone()).or_insert_with(|| (kind, value, 0)).2 += 1;
        edges.push(json!({ "source": inc_id, "target": ind_id }));
    }
    let mut nodes: Vec<Value> = incidents.into_values().collect();
    nodes.extend(indicators.into_iter().map(|(id, (kind, value, degree))| {
        json!({ "id": id, "kind": "indicator", "type": kind, "label": value, "degree": degree })
    }));
    ok(json!({
        "success": true, "nodes": nodes, "edges": edges, "truncated": truncated,
        "networks_source": analysis.source,
    }))
}

