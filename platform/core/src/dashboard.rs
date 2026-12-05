use super::*;

// ---------- панель, поиск, страница индикатора, граф ----------

pub(crate) async fn stats(State(st):State<AppState>,user:AuthUser)->ApiResult {
    let inc=user.incident_filter("i");let ind=user.indicator_filter("x");let req=user.request_filter("r");
    let pending:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM requests r WHERE r.status='pending' AND {req}")).fetch_one(&st.db).await?;
    let queries=[format!("SELECT count(*) FROM incidents i WHERE {inc}"),format!("SELECT count(*) FROM incidents i WHERE i.status='open' AND {inc}"),
        format!("SELECT count(*) FROM (SELECT DISTINCT x.type,x.value FROM indicators x WHERE {ind}) t"),
        format!("SELECT count(*) FROM (SELECT DISTINCT a.incident_id,b.incident_id FROM indicators a JOIN indicators b ON a.type=b.type AND a.value=b.value AND a.incident_id<b.incident_id WHERE {} AND {}) t",user.indicator_filter("a"),user.indicator_filter("b")),
        "SELECT count(*) FROM services WHERE enabled AND deleted_at IS NULL AND status='up'".into(),"SELECT count(*) FROM services WHERE deleted_at IS NULL".into()];
    let mut counts=Vec::new();for query in queries {counts.push(sqlx::query_scalar::<_,i64>(&query).fetch_one(&st.db).await?);}
    let by_type:Vec<(String,i64)>=sqlx::query_as(&format!("SELECT type,count(*) FROM (SELECT DISTINCT x.type,x.value FROM indicators x WHERE {ind}) t GROUP BY type ORDER BY 2 DESC,type")).fetch_all(&st.db).await?;
    let top:Vec<(String,String,i64)>=sqlx::query_as(&format!("SELECT x.type,x.value,count(DISTINCT x.incident_id) FROM indicators x WHERE {ind} GROUP BY x.type,x.value HAVING count(DISTINCT x.incident_id)>1 ORDER BY 3 DESC,x.value LIMIT 8")).fetch_all(&st.db).await?;
    let findings=if user.can("findings.view"){sqlx::query_scalar::<_,i64>(&format!("SELECT count(*) FROM findings f WHERE f.status='new' AND {}",user.finding_filter("f"))).fetch_one(&st.db).await?}else{0};
    let show=user.personal()&&user.can("indicators.view");
    ok(json!({"success":true,"incidents":if user.can("incidents.view"){counts[0]}else{0},"open":if user.can("incidents.view"){counts[1]}else{0},
        "indicators":if user.can("indicators.view"){counts[2]}else{0},"links":if user.can("networks.view"){counts[3]}else{0},"services_up":if user.can("services.view"){counts[4]}else{0},"services":if user.can("services.view"){counts[5]}else{0},
        "pending_requests":if user.can("requests.view"){pending}else{0},"new_findings":findings,
        "by_type":by_type.into_iter().filter(|_|show).map(|(kind,count)|json!({"type":kind,"count":count})).collect::<Vec<_>>(),
        "top_indicators":top.into_iter().filter(|_|show).map(|(kind,value,count)|json!({"type":kind,"value":value,"incidents":count})).collect::<Vec<_>>() }))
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
    user.require_permission("search.view")?;
    let q = p.q.trim();
    if q.chars().count() < 2 {
        return ok(json!({ "success": true, "incidents": [], "indicators": [] }));
    }
    let pattern = like_pattern(q);
    let digits: String = q.chars().filter(|c| c.is_ascii_digit()).collect();
    // Телефон ищем по одним цифрам: «777 123» найдёт +7 777 123…
    let digits_pattern = if digits.len() >= 4 { format!("%{digits}%") } else { String::new() };
    let compact: String = q.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let financial_pattern = if compact.len() >= 4 { like_pattern(&compact) } else { String::new() };
    let id_query = q.trim_start_matches('#').parse::<i64>().unwrap_or(-1);

    let rows: Vec<(i64, String, String)> = sqlx::query_as(&format!(
        "SELECT i.id,i.title,i.status FROM incidents i
         WHERE (id = $1 OR title ILIKE $2) AND {}
         ORDER BY (id = $1) DESC, id DESC LIMIT 8",user.incident_filter("i"))
    )
    .bind(id_query)
    .bind(&pattern)
    .fetch_all(&st.db)
    .await?;
    let incidents: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, status)| json!({ "id": id, "title": title, "status": status }))
        .collect();

    let rows: Vec<(String, String, i64)> = sqlx::query_as(&format!(
        "SELECT type,value,COUNT(DISTINCT incident_id) FROM indicators x
         WHERE (value ILIKE $1 OR (type = 'phone' AND $2 <> '' AND value LIKE $2)
            OR (type IN ('card','iban') AND $3 <> '' AND value ILIKE $3)) AND {}
         GROUP BY type, value ORDER BY 3 DESC, MAX(id) DESC LIMIT 12",user.indicator_filter("x"))
    )
    .bind(&pattern)
    .bind(&digits_pattern)
    .bind(&financial_pattern)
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
    user.require_permission("indicators.view")?;
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(&format!(
        "SELECT inc.id, inc.title, inc.status, {created}, x.hash
         FROM indicators x JOIN incidents inc ON inc.id = x.incident_id
         WHERE x.type = $1 AND x.value = $2 AND {scope} ORDER BY inc.id DESC",
        scope=user.incident_filter("inc"),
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
    let rows: Vec<(String, String, i64)> = sqlx::query_as(&format!(
        "SELECT y.type, y.value, COUNT(DISTINCT y.incident_id)
         FROM indicators x JOIN indicators y
           ON y.incident_id = x.incident_id AND NOT (y.type = x.type AND y.value = x.value)
         WHERE x.type = $1 AND x.value = $2 AND {}
         GROUP BY y.type, y.value ORDER BY 3 DESC, y.value LIMIT 50",user.indicator_filter("x"))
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
    let seen_in_sources = sightings(&st.db, &p.value, host.as_deref(),&user).await?;
    ok(json!({
        "success": true,
        "osint": if user.can("osint.view") {osint}else{None},
        "username_osint": if user.can("osint.view") {username_osint}else{None},
        "sightings": if user.can("findings.view") {seen_in_sources}else{Vec::new()},
        "indicator": { "type": p.kind, "value": p.value, "sha256": sha, "host": host },
        "incidents": incidents,
        "related": related,
        "enrichment": if user.can("osint.view") {enrichment}else{None},
    }))
}

/// Граф «инцидент — индикатор» для визуализатора. Пока строит ядро по точным
/// совпадениям; позже эту работу заберёт Graph Engine.
pub(crate) async fn graph(State(st): State<AppState>, user: AuthUser,Query(q):Query<GraphTimeQuery>) -> ApiResult {
    user.require_permission("networks.view")?;q.validate()?;
    let analysis=analysis_for(&st,&user).await?;
    let members=if let Some(id)=q.net{Some(analysis.clusters.iter().find(|c|c.id==id).ok_or_else(||ApiError::not_found("Сеть"))?.incidents.clone())}else{None};
    let rows: Vec<(i64, String, String, String, String,String,String,bool)> = sqlx::query_as(&format!(
        "SELECT x.incident_id,inc.title,inc.status,x.type,x.value,{created},{observed},x.time_estimated
         FROM indicators x JOIN incidents inc ON inc.id=x.incident_id
         WHERE {scope} AND ($1::text IS NULL OR x.observed_at>=($1::date::timestamp AT TIME ZONE 'UTC'))
          AND ($2::text IS NULL OR x.observed_at<(($2::date+1)::timestamp AT TIME ZONE 'UTC'))
          AND ($3::bigint[] IS NULL OR inc.id=ANY($3))
         ORDER BY x.observed_at DESC,x.id DESC LIMIT $4",scope=user.incident_filter("inc"),created=ts("inc.created_at"),observed=ts("x.observed_at")))
        .bind(&q.from).bind(&q.to).bind(members).bind(MAX_GRAPH_ROWS+1).fetch_all(&st.db).await?;
    let truncated=rows.len() as i64>MAX_GRAPH_ROWS;
    let mut incidents:BTreeMap<i64,Value>=BTreeMap::new();let mut indicators:BTreeMap<String,(String,String,i64)>=BTreeMap::new();let mut edges=Vec::new();
    for(id,title,status,kind,value,created,observed,estimated)in rows.into_iter().take(MAX_GRAPH_ROWS as usize){
        let inc_id=format!("i:{id}");let ind_id=format!("x:{kind}:{value}");
        incidents.entry(id).or_insert_with(||json!({"id":inc_id,"kind":"incident","ref":id,"label":title,"status":status,"network":analysis.network_of.get(&id),"created_at":created}));
        indicators.entry(ind_id.clone()).or_insert_with(||(kind,value,0)).2+=1;
        edges.push(json!({"source":inc_id,"target":ind_id,"observed_at":observed,"time_estimated":estimated}));
    }
    let mut nodes:Vec<Value>=incidents.into_values().collect();nodes.extend(indicators.into_iter().map(|(id,(kind,value,degree))|json!({"id":id,"kind":"indicator","type":kind,"label":value,"degree":degree})));
    ok(json!({"success":true,"nodes":nodes,"edges":edges,"truncated":truncated,"networks_source":analysis.source,"period":{"from":q.from,"to":q.to,"basis":"current_edges_observed_at_utc"}}))
}
