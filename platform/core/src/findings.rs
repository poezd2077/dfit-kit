use super::*;

// ---------- находки из открытых источников (Collector Service) ----------

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct CollectorConfig {
    pub(crate) feeds_enabled: bool,
    pub(crate) ct_enabled: bool,
    pub(crate) dnstwist_enabled: bool,
    pub(crate) telegram_enabled: bool,
    /// Настоящие домены брендов: их и поддомены не трогаем, по ним ищем похожие (dnstwist).
    pub(crate) brands: Vec<String>,
    /// Слова, по которым домен считается похожим на бренд.
    pub(crate) keywords: Vec<String>,
    /// Публичные Telegram-каналы, где публикуют номера и сайты мошенников.
    pub(crate) channels: Vec<String>,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        let list = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect();
        Self {
            feeds_enabled: true,
            ct_enabled: true,
            dnstwist_enabled: true,
            telegram_enabled: true,
            brands: list(&[
                "kaspi.kz", "halykbank.kz", "homebank.kz", "egov.kz", "jusan.kz", "bcc.kz", "freedombank.kz",
                "kazpost.kz", "olx.kz", "krisha.kz", "kolesa.kz",
            ]),
            // Только отличительные слова: «krisha» — ещё и имя, «kolesa» — обычное русское слово.
            keywords: list(&["kaspi", "halyk", "homebank", "egov", "jusan", "freedombank", "kazpost"]),
            channels: Vec::new(),
        }
    }
}

pub(crate) async fn collector_config(db: &PgPool) -> Result<CollectorConfig, ApiError> {
    Ok(setting(db, "collector.config").await?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
}

/// Внутреннее API: что собирать — сервис спрашивает раз в минуту.
pub(crate) async fn internal_collector_config(State(st): State<AppState>, headers: HeaderMap) -> ApiResult {
    require_service(&st, &headers)?;
    let mut config=collector_config(&st.db).await?;
    if service_accepts(&st,"collector-service").await.is_err(){config.feeds_enabled=false;config.ct_enabled=false;config.dnstwist_enabled=false;config.telegram_enabled=false;}
    ok(serde_json::to_value(config).unwrap_or_default())
}

#[derive(Deserialize)]
pub(crate) struct FindingIn {
    pub(crate) source: String,
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) value: String,
    #[serde(default)]
    pub(crate) context: String,
    #[serde(default)]
    pub(crate) url: Option<String>,
    #[serde(default)]
    pub(crate) matched: Option<String>,
    /// Оставить, только если индикатор уже есть в базе (для фидов со всего мира).
    #[serde(default)]
    pub(crate) keep_if_known: bool,
}

#[derive(Deserialize)]
pub(crate) struct FindingsIn {
    pub(crate) items: Vec<FindingIn>,
}

/// Внутреннее API: Collector Service передаёт находки. Повтор той же находки обновляет время и счётчик,
/// но не меняет решение следователя.
pub(crate) async fn internal_findings(State(st): State<AppState>, headers: HeaderMap, ApiJson(p): ApiJson<FindingsIn>) -> ApiResult {
    require_service(&st, &headers)?;
    service_accepts(&st,"collector-service").await?;
    if p.items.len() > 500 {
        return Err(ApiError::bad("Не больше 500 находок за раз"));
    }
    let mut stored = 0;
    let mut db = st.db.acquire().await?;
    for f in p.items {
        let source: String = f.source.trim().chars().take(80).collect();
        let Ok(value) = normalize(&f.kind, &f.value) else { continue };
        if source.is_empty() || f.kind == "other" {
            continue;
        }
        let host = host_of(&f.kind, &value);
        if f.keep_if_known {
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM indicators WHERE value = $1 OR (type = 'domain' AND value = $2))",
            )
            .bind(&value)
            .bind(&host)
            .fetch_one(&mut *db)
            .await?;
            if !known {
                continue;
            }
        }
        let context: String = f.context.chars().take(1000).collect();
        let url = f.url.filter(|u| u.starts_with("https://") || u.starts_with("http://")).map(|u| u.chars().take(500).collect::<String>());
        let matched = f.matched.map(|m| m.chars().take(100).collect::<String>());
        sqlx::query(
            "INSERT INTO findings (source, type, value, host, matched, context, source_url) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (source, type, value) DO UPDATE SET last_seen = now(), seen = findings.seen + 1",
        )
        .bind(&source)
        .bind(&f.kind)
        .bind(&value)
        .bind(&host)
        .bind(&matched)
        .bind(&context)
        .bind(&url)
        .execute(&mut *db)
        .await?;
        stored += 1;
    }
    ok(json!({ "success": true, "stored": stored }))
}

/// Есть ли индикатор находки в базе (по значению или по сайту).

#[derive(Deserialize)]
pub(crate) struct FindingsQ {
    #[serde(default)]
    pub(crate) status: Option<String>,
    #[serde(default)]
    pub(crate) source: Option<String>,
    #[serde(default)]
    pub(crate) known: Option<bool>,
    #[serde(default)]
    pub(crate) offset: Option<i64>,
    #[serde(default)]
    pub(crate) limit: Option<i64>,
}

pub(crate) async fn list_findings(State(st): State<AppState>, user: AuthUser, Query(q): Query<FindingsQ>) -> ApiResult {
    user.require_permission("findings.view")?;
    let status = q.status.unwrap_or_else(|| "new".into());
    if !["new", "accepted", "rejected"].contains(&status.as_str()) {
        return Err(ApiError::bad("Статус: new, accepted или rejected"));
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);
    // Источник задаётся префиксом: «telegram» — все каналы, «feed» — все фиды.
    let source = q.source.filter(|s| !s.is_empty());
    let finding_scope=user.finding_filter("f");
    let finding_known=format!("EXISTS(SELECT 1 FROM indicators x WHERE (x.value=f.value OR (f.host IS NOT NULL AND x.type='domain' AND x.value=f.host)) AND {})",user.indicator_filter("x"));
    let filter = format!(
        "{finding_scope} AND f.status = $1 AND ($2::text IS NULL OR f.source = $2 OR f.source LIKE $2 || ':%') AND ($3::bool IS NULL OR {finding_known} = $3)"
    );
    let total: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM findings f WHERE {filter}"))
        .bind(&status)
        .bind(&source)
        .bind(q.known)
        .fetch_one(&st.db)
        .await?;
    type Row = (i64, String, String, String, Option<String>, String, Option<String>, String, String, i32, Option<i64>, Option<String>, String, bool);
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT f.id, f.source, f.type, f.value, f.matched, f.context, f.source_url, {first}, {last}, f.seen,
                f.incident_id, u.username, f.comment, {finding_known}
         FROM findings f LEFT JOIN users u ON u.id = f.reviewed_by
         WHERE {filter} ORDER BY {finding_known} DESC, f.last_seen DESC, f.id DESC LIMIT {limit} OFFSET {offset}",
        first = ts("f.first_seen"),
        last = ts("f.last_seen")
    ))
    .bind(&status)
    .bind(&source)
    .bind(q.known)
    .fetch_all(&st.db)
    .await?;
    let counts: Vec<(String, i64)> = sqlx::query_as(&format!("SELECT status,COUNT(*) FROM findings f WHERE {finding_scope} GROUP BY status")).fetch_all(&st.db).await?;
    let sources: Vec<(String, i64)> = sqlx::query_as(&format!(
        "SELECT split_part(source, ':', 1), COUNT(*) FROM findings f WHERE status = $1 AND {finding_scope} GROUP BY 1 ORDER BY 2 DESC")
    )
    .bind(&status)
    .fetch_all(&st.db)
    .await?;
    let findings: Vec<Value> = rows
        .into_iter()
        .map(|(id, source, kind, value, matched, context, url, first, last, seen, incident_id, reviewer, comment, known)| {
            json!({ "id": id, "status": status, "source": source, "type": kind, "value": value, "matched": matched, "context": context,
                    "url": url, "first_seen": first, "last_seen": last, "seen": seen, "incident_id": incident_id,
                    "reviewer": reviewer, "comment": comment, "known": known })
        })
        .collect();
    ok(json!({
        "success": true, "findings": findings, "total": total,
        "counts": counts.into_iter().map(|(k, v)| (k, json!(v))).collect::<serde_json::Map<String, Value>>(),
        "sources": sources.into_iter().map(|(s, n)| json!({ "source": s, "count": n })).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
pub(crate) struct AcceptFindingIn {
    /// Добавить в существующий инцидент; без него создаётся новый.
    #[serde(default)]
    pub(crate) incident_id: Option<i64>,
    #[serde(default)]
    pub(crate) title: Option<String>,
}

/// Принять находку: индикатор попадает в новый или существующий инцидент.
pub(crate) async fn accept_finding(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(a): ApiJson<AcceptFindingIn>,
) -> ApiResult {
    user.require_permission("findings.accept")?;
    let allowed:bool=sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM findings f WHERE f.id=$1 AND {})",user.finding_filter("f"))).bind(id).fetch_one(&st.db).await?;
    if !allowed{return Err(ApiError::not_found("Находка"));}
    let row: Option<(String, String, String, String, Option<String>, String)> =
        sqlx::query_as("SELECT source, type, value, context, source_url, status FROM findings WHERE id = $1")
            .bind(id)
            .fetch_optional(&st.db)
            .await?;
    let (source, kind, value, context, url, status) = row.ok_or_else(|| ApiError::not_found("Находка"))?;
    if status != "new" {
        return Err(ApiError::new(StatusCode::CONFLICT, "already_reviewed", "Находку уже рассмотрели"));
    }
    let hashes = hash_indicators(&st, &[(kind.clone(), value.clone())]).await;
    let mut tx = st.db.begin().await?;
    let n = sqlx::query("UPDATE findings SET status = 'accepted', reviewed_by = $1, reviewed_at = now() WHERE id = $2 AND status = 'new'")
        .bind(user.id)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(ApiError::new(StatusCode::CONFLICT, "already_reviewed", "Находку уже рассмотрели"));
    }
    let origin = match &url {
        Some(u) => format!("Источник: {source}, {u}"),
        None => format!("Источник: {source}"),
    };
    let incident_id = match a.incident_id {
        Some(inc) => {
            user.check_incident(&st,inc).await?;
            incident_exists(&mut tx, inc).await?;
            insert_indicator(&mut tx, inc, &kind, &value, &hashes[0]).await?;
            event(&mut tx, inc, Some(user.id), "indicator_added", &format!("{value} — из находки #{id}. {origin}")).await?;
            inc
        }
        None => {
            user.creation_ready(false)?;
            let title = a.title.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).unwrap_or_else(|| format!("Находка: {value}"));
            if title.chars().count() > 200 {
                return Err(ApiError::bad("Название: до 200 символов"));
            }
            let description = format!("{context}\n\n{origin}").trim().to_string();
            let inc: i64 = sqlx::query_scalar("INSERT INTO incidents (title, description, created_by,department_id,assignee_id) VALUES ($1, $2, $3,$4,$5) RETURNING id")
                .bind(&title)
                .bind(&description)
                .bind(user.id).bind(user.department_id).bind(user.new_assignee(false))
                .fetch_one(&mut *tx)
                .await?;
            insert_indicator(&mut tx, inc, &kind, &value, &hashes[0]).await?;
            event(&mut tx, inc, Some(user.id), "created", &format!("из находки #{id}")).await?;
            inc
        }
    };
    sqlx::query("UPDATE findings SET incident_id = $1 WHERE id = $2").bind(incident_id).bind(id).execute(&mut *tx).await?;
    audit(&mut tx, Some(user.id), "finding.accept", &format!("находка #{id} {value} -> инцидент #{incident_id}")).await;
    tx.commit().await?;
    ok(json!({ "success": true, "incident_id": incident_id }))
}

#[derive(Deserialize)]
pub(crate) struct RejectFindingsIn {
    pub(crate) ids: Vec<i64>,
    #[serde(default)]
    pub(crate) comment: String,
}

/// Отклонить одну или несколько находок (ложное совпадение, не мошенничество).
pub(crate) async fn reject_findings(State(st): State<AppState>, user: AuthUser, ApiJson(r): ApiJson<RejectFindingsIn>) -> ApiResult {
    user.require_permission("findings.reject")?;
    if r.ids.is_empty() || r.ids.len() > 500 {
        return Err(ApiError::bad("Нужно от 1 до 500 находок"));
    }
    let visible:i64=sqlx::query_scalar(&format!("SELECT count(*) FROM findings f WHERE f.id=ANY($1) AND {}",user.finding_filter("f"))).bind(&r.ids).fetch_one(&st.db).await?;
    if visible!=r.ids.iter().collect::<std::collections::HashSet<_>>().len() as i64 {return Err(ApiError::not_found("Находка"));}
    let comment: String = r.comment.trim().chars().take(500).collect();
    let mut tx = st.db.begin().await?;
    let n = sqlx::query(
        "UPDATE findings SET status = 'rejected', reviewed_by = $1, reviewed_at = now(), comment = $2
         WHERE id = ANY($3) AND status = 'new'",
    )
    .bind(user.id)
    .bind(&comment)
    .bind(&r.ids)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    audit(&mut tx, Some(user.id), "finding.reject", &format!("отклонено находок: {n}{}", if comment.is_empty() { String::new() } else { format!(" ({comment})") })).await;
    tx.commit().await?;
    ok(json!({ "success": true, "rejected": n }))
}

pub(crate) async fn get_collector_settings(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_permission("collector.view")?;
    let cfg = collector_config(&st.db).await?;
    let health = match service_url(&st, "collector-service").await {
        Some(u) => match st.http.get(format!("{u}/api/v1/health")).timeout(Duration::from_secs(3)).send().await {
            Ok(r) => r.json::<Value>().await.ok(),
            Err(_) => None,
        },
        None => None,
    };
    ok(json!({ "success": true, "config": cfg, "service_up": health.is_some(), "health": health }))
}

pub(crate) async fn set_collector_settings(State(st): State<AppState>, user: AuthUser, ApiJson(mut c): ApiJson<CollectorConfig>) -> ApiResult {
    user.require_permission("collector.manage")?;
    let clean = |xs: Vec<String>, max: usize| -> Vec<String> {
        let mut out: Vec<String> = xs.into_iter().map(|x| x.trim().to_lowercase()).filter(|x| !x.is_empty() && x.len() <= 100).collect();
        out.dedup();
        out.truncate(max);
        out
    };
    c.brands = clean(c.brands, 30).into_iter().filter_map(|b| normalize("domain", &b).ok()).collect();
    c.keywords = clean(c.keywords, 50);
    if c.keywords.iter().any(|k| k.chars().count() < 4) {
        return Err(ApiError::bad("Ключевые слова — не короче 4 букв, иначе совпадений будет слишком много"));
    }
    c.channels = c.channels.into_iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).take(50).collect();
    let mut tx = st.db.begin().await?;
    set_setting(&mut tx, "collector.config", &serde_json::to_string(&c).unwrap_or_default()).await?;
    let on: Vec<&str> = [("фиды", c.feeds_enabled), ("сертификаты", c.ct_enabled), ("dnstwist", c.dnstwist_enabled), ("telegram", c.telegram_enabled)]
        .into_iter()
        .filter_map(|(n, e)| e.then_some(n))
        .collect();
    audit(&mut tx, Some(user.id), "collector.settings", &format!(
        "включено: {}; брендов {}, слов {}, каналов {}", if on.is_empty() { "ничего".into() } else { on.join(", ") },
        c.brands.len(), c.keywords.len(), c.channels.len()
    )).await;
    tx.commit().await?;
    ok(json!({ "success": true, "config": c }))
}

#[derive(Deserialize)]
pub(crate) struct CollectorRunIn {
    pub(crate) source: String,
}

/// Запустить сбор сейчас, не дожидаясь расписания.
pub(crate) async fn run_collector(State(st): State<AppState>, user: AuthUser, ApiJson(r): ApiJson<CollectorRunIn>) -> ApiResult {
    user.require_permission("collector.manage")?;
    if !["feeds", "dnstwist", "telegram"].contains(&r.source.as_str()) {
        return Err(ApiError::bad("Источник: feeds, dnstwist или telegram"));
    }
    call_service(&st, "collector-service", "/collector/run", &json!({ "source": r.source }))
        .await
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "Collector Service недоступен"))?;
    let mut db = st.db.acquire().await?;
    audit(&mut db, Some(user.id), "collector.run", &r.source).await;
    ok(json!({ "success": true }))
}

/// Где индикатор встречался в открытых источниках — для страницы индикатора.
pub(crate) async fn sightings(db: &PgPool, value: &str, host: Option<&str>,user:&AuthUser) -> Result<Vec<Value>, ApiError> {
    let rows: Vec<(i64, String, String, Option<String>, String, String, i32)> = sqlx::query_as(&format!(
        "SELECT id, source, context, source_url, status, {last}, seen FROM findings f
         WHERE (value = $1 OR ($2::text IS NOT NULL AND host = $2)) AND {scope} ORDER BY last_seen DESC LIMIT 20",
        scope=user.finding_filter("f"),last = ts("last_seen")
    ))
    .bind(value)
    .bind(host)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, source, context, url, status, last, seen)| json!({ "id": id, "source": source, "context": context, "url": url, "status": status, "last_seen": last, "seen": seen }))
        .collect())
}

