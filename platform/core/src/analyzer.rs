use super::*;

// ---------- разбор текста и обогащение (Analyzer Service) ----------

/// Имя сайта из домена или ссылки; для остальных типов — ничего.
pub(crate) fn host_of(kind: &str, value: &str) -> Option<String> {
    if kind != "domain" && kind != "url" {
        return None;
    }
    normalize("domain", value).ok()
}

/// Сохранённые сведения о доменах: хост -> данные с датой запроса.
pub(crate) async fn load_enrichments(db: &PgPool, hosts: &[String]) -> Result<serde_json::Map<String, Value>, ApiError> {
    let mut out = serde_json::Map::new();
    if hosts.is_empty() {
        return Ok(out);
    }
    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(&format!(
        "SELECT e.host, e.data, {fetched}, u.username FROM enrichments e
         LEFT JOIN users u ON u.id = e.fetched_by WHERE e.host = ANY($1)",
        fetched = ts("e.fetched_at")
    ))
    .bind(hosts)
    .fetch_all(db)
    .await?;
    for (host, data, fetched_at, by) in rows {
        let mut v: Value = serde_json::from_str(&data).unwrap_or_else(|_| json!({}));
        v["fetched_at"] = json!(fetched_at);
        v["fetched_by"] = json!(by);
        out.insert(host, v);
    }
    Ok(out)
}

#[derive(Deserialize)]
pub(crate) struct ExtractIn {
    pub(crate) text: String,
}

/// Находит в тексте жалобы телефоны, сайты, почту, ники и карты.
pub(crate) async fn extract_indicators(State(st): State<AppState>, _user: AuthUser, ApiJson(e): ApiJson<ExtractIn>) -> ApiResult {
    if e.text.chars().count() > 20_000 {
        return Err(ApiError::bad("Текст: не длиннее 20 000 символов"));
    }
    let Some(v) = call_service(&st, "analyzer-service", "/text/extract", &json!({ "text": e.text })).await else {
        // Без сервиса ядро текст не разбирает: индикаторы можно ввести руками.
        return ok(json!({ "success": true, "available": false, "indicators": [], "markers": [] }));
    };
    // Найденное проходит ту же проверку, что и введённое руками; непригодное отбрасываем.
    let mut seen = HashSet::new();
    let indicators: Vec<Value> = v["indicators"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|i| {
                    let kind = i["type"].as_str()?;
                    let value = normalize(kind, i["value"].as_str()?).ok()?;
                    seen.insert((kind.to_string(), value.clone()))
                        .then(|| json!({ "type": kind, "value": value, "what": i["what"] }))
                })
                .collect()
        })
        .unwrap_or_default();
    ok(json!({ "success": true, "available": true, "indicators": indicators, "markers": v["markers"] }))
}

#[derive(Deserialize)]
pub(crate) struct EnrichIn {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) value: String,
}

/// Запрашивает сведения о домене во внешних источниках (DNS, RDAP) и сохраняет их.
/// Только по явной просьбе следователя: наружу уходит имя домена.
pub(crate) async fn enrich_indicator(State(st): State<AppState>, user: AuthUser, ApiJson(e): ApiJson<EnrichIn>) -> ApiResult {
    user.require_permission("osint.run")?;
    let host = host_of(&e.kind, &e.value).ok_or_else(|| ApiError::bad("Сведения есть только для доменов и ссылок"))?;
    let value=normalize(&e.kind,&e.value).map_err(ApiError::bad)?;
    if e.kind=="domain" {
        let visible:Vec<(String,String)>=sqlx::query_as(&format!("SELECT DISTINCT x.type,x.value FROM indicators x WHERE x.type IN ('domain','url') AND {} AND x.value ILIKE $1",user.indicator_filter("x"))).bind(like_pattern(&value)).fetch_all(&st.db).await?;
        if !visible.iter().any(|(kind,v)|host_of(kind,v).as_deref()==Some(value.as_str())) {return Err(ApiError::not_found("Индикатор"));}
    }else{user.check_indicator(&st,&e.kind,&value).await?;}
    let body = json!({ "domain": host });
    let v = call_service_within(&st, "analyzer-service", "/enrich/domain", &body, Duration::from_secs(25))
        .await
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Analyzer Service недоступен"))?;
    let data = v["result"].clone();
    let mut db = st.db.acquire().await?;
    sqlx::query(
        "INSERT INTO enrichments (host, data, fetched_by) VALUES ($1, $2, $3)
         ON CONFLICT (host) DO UPDATE SET data = excluded.data, fetched_by = excluded.fetched_by, fetched_at = now()",
    )
    .bind(&host)
    .bind(data.to_string())
    .bind(user.id)
    .execute(&mut *db)
    .await?;
    audit(&mut db, Some(user.id), "indicator.enrich", &host).await;
    let stored = load_enrichments(&st.db, std::slice::from_ref(&host)).await?;
    ok(json!({ "success": true, "host": host, "enrichment": stored.get(&host) }))
}

