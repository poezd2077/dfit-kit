use super::*;

// ---------- сети мошенников (Graph Engine) ----------

pub(crate) struct Cluster {
    pub(crate) id: i64,
    pub(crate) incidents: Vec<i64>,
    pub(crate) indicators: Vec<Value>,
}

pub struct Analysis {
    /// Кто считал: "graph-service" или "core" (запасной расчёт).
    pub(crate) source: &'static str,
    pub(crate) clusters: Vec<Cluster>,
    pub(crate) bridges: Vec<Value>,
    pub(crate) network_of: HashMap<i64, i64>,
}

pub(crate) async fn load_edges(db: &PgPool) -> Result<Vec<(i64, String, String)>, ApiError> {
    Ok(sqlx::query_as("SELECT incident_id, type, value FROM indicators ORDER BY id DESC LIMIT $1")
        .bind(MAX_NETWORK_EDGES)
        .fetch_all(db)
        .await?)
}

pub(crate) async fn scoped_edges(st:&AppState,user:&AuthUser)->Result<Vec<(i64,String,String)>,ApiError> {
    Ok(sqlx::query_as(&format!("SELECT x.incident_id,x.type,x.value FROM indicators x WHERE {} ORDER BY x.id DESC LIMIT $1",user.indicator_filter("x")))
        .bind(MAX_NETWORK_EDGES).fetch_all(&st.db).await?)
}
pub(crate) async fn analysis_for(st:&AppState,user:&AuthUser)->Result<Arc<Analysis>,ApiError> {
    if user.incident_scope==RecordScope::All {analysis(st).await}else{Ok(Arc::new(components(&scoped_edges(st,user).await?)))}
}

pub(crate) fn edges_json(edges: &[(i64, String, String)]) -> Vec<Value> {
    edges.iter().map(|(i, k, v)| json!({ "incident_id": i, "type": k, "value": v })).collect()
}

/// Запасной расчёт без Graph Engine: сеть — это всё, что связано общими
/// индикаторами (связная компонента). Грубее, чем сообщества, и без оценки узлов.
pub(crate) fn components(edges: &[(i64, String, String)]) -> Analysis {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut parent: Vec<usize> = Vec::new();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    let mut node = |key: String, parent: &mut Vec<usize>| -> usize {
        let next = parent.len();
        *index.entry(key).or_insert_with(|| {
            parent.push(next);
            next
        })
    };
    let mut pairs = Vec::with_capacity(edges.len());
    for (incident, kind, value) in edges {
        let a = node(format!("i:{incident}"), &mut parent);
        let b = node(format!("x:{kind}:{value}"), &mut parent);
        pairs.push((a, b));
        let (ra, rb) = (find(&mut parent, a), find(&mut parent, b));
        if ra != rb {
            parent[ra] = rb;
        }
    }
    let mut incidents: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
    let mut degree: BTreeMap<usize, BTreeMap<(String, String), i64>> = BTreeMap::new();
    for ((incident, kind, value), (a, _)) in edges.iter().zip(&pairs) {
        let root = find(&mut parent, *a);
        let list = incidents.entry(root).or_default();
        if !list.contains(incident) {
            list.push(*incident);
        }
        *degree.entry(root).or_default().entry((kind.clone(), value.clone())).or_insert(0) += 1;
    }
    let mut clusters: Vec<Cluster> = incidents
        .into_iter()
        .map(|(root, mut list)| {
            list.sort_unstable();
            let mut indicators: Vec<((String, String), i64)> = degree.remove(&root).unwrap_or_default().into_iter().collect();
            indicators.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            Cluster {
                id: list[0],
                indicators: indicators
                    .into_iter()
                    .map(|((kind, value), d)| json!({ "type": kind, "value": value, "degree": d, "betweenness": 0.0, "bridge": false }))
                    .collect(),
                incidents: list,
            }
        })
        .collect();
    clusters.sort_by(|a, b| b.incidents.len().cmp(&a.incidents.len()).then(a.id.cmp(&b.id)));
    let network_of = clusters.iter().flat_map(|c| c.incidents.iter().map(move |i| (*i, c.id))).collect();
    Analysis { source: "core", clusters, bridges: Vec::new(), network_of }
}

pub(crate) fn parse_analysis(v: &Value) -> Option<Analysis> {
    let mut clusters = Vec::new();
    for c in v["clusters"].as_array()? {
        clusters.push(Cluster {
            id: c["id"].as_i64()?,
            incidents: c["incidents"].as_array()?.iter().filter_map(Value::as_i64).collect(),
            indicators: c["indicators"].as_array()?.clone(),
        });
    }
    let network_of = clusters.iter().flat_map(|c| c.incidents.iter().map(move |i| (*i, c.id))).collect();
    Some(Analysis {
        source: "graph-service",
        clusters,
        bridges: v["bridges"].as_array().cloned().unwrap_or_default(),
        network_of,
    })
}

/// Разбор графа на сети. Результат хранится в памяти и пересчитывается, только
/// когда изменились индикаторы или появился/пропал Graph Engine.
pub(crate) async fn analysis(st: &AppState) -> Result<Arc<Analysis>, ApiError> {
    let (max_id, count): (i64, i64) = sqlx::query_as("SELECT COALESCE(MAX(id), 0), COUNT(*) FROM indicators")
        .fetch_one(&st.db)
        .await?;
    let engine = service_url(st, "graph-service").await.is_some();
    let key = format!("{max_id}:{count}:{engine}");
    let mut cache = st.analysis.lock().await;
    if let Some((k, a)) = cache.as_ref() {
        if *k == key {
            return Ok(a.clone());
        }
    }
    let edges = load_edges(&st.db).await?;
    let mut result = None;
    if engine && !edges.is_empty() {
        let body = json!({ "edges": edges_json(&edges) });
        if let Some(v) = call_service_within(st, "graph-service", "/graph/analyze", &body, Duration::from_secs(20)).await {
            result = parse_analysis(&v);
        }
    }
    // Сервис не ответил — считаем сами и не запоминаем как «с сервисом»: в следующий раз попробуем снова.
    let from_engine = result.is_some();
    let a = Arc::new(result.unwrap_or_else(|| components(&edges)));
    *cache = Some((if from_engine { key } else { format!("{max_id}:{count}:false") }, a.clone()));
    Ok(a)
}

/// Самое частое название среди инцидентов сети — её рабочее имя.
pub(crate) fn common_title(titles: &[&str]) -> String {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for t in titles {
        *count.entry(t.strip_prefix("Заявка: ").unwrap_or(t)).or_insert(0) += 1;
    }
    count.into_iter().max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0))).map(|(t, _)| t.to_string()).unwrap_or_default()
}

pub(crate) async fn list_networks(State(st): State<AppState>, user: AuthUser) -> ApiResult {
    user.require_permission("networks.view")?;
    let analysis = analysis_for(&st,&user).await?;
    let rows: Vec<(i64, String, String)> = sqlx::query_as(&format!("SELECT i.id,i.title,i.status FROM incidents i WHERE {}",user.incident_filter("i"))).fetch_all(&st.db).await?;
    let info: HashMap<i64, (String, String)> = rows.into_iter().map(|(id, t, s)| (id, (t, s))).collect();
    let networks: Vec<Value> = analysis
        .clusters
        .iter()
        .filter(|c| c.incidents.len() > 1)
        .map(|c| {
            let known: Vec<&(String, String)> = c.incidents.iter().filter_map(|i| info.get(i)).collect();
            let titles: Vec<&str> = known.iter().map(|(t, _)| t.as_str()).collect();
            json!({
                "id": c.id,
                "title": common_title(&titles),
                "incidents": c.incidents.len(),
                "open": known.iter().filter(|(_, s)| s == "open").count(),
                "indicators": c.indicators.len(),
                "key": c.indicators.first(),
                "bridges": c.indicators.iter().filter(|i| i["bridge"] == true).count(),
            })
        })
        .collect();
    ok(json!({
        "success": true,
        "networks": networks,
        "bridges": analysis.bridges,
        "source": analysis.source,
        "singles": analysis.clusters.iter().filter(|c| c.incidents.len() == 1).count(),
    }))
}

pub(crate) async fn get_network(State(st): State<AppState>, user: AuthUser, Path(id): Path<i64>) -> ApiResult {
    user.require_permission("networks.view")?;
    let analysis = analysis_for(&st,&user).await?;
    let cluster = analysis
        .clusters
        .iter()
        .find(|c| c.id == id && c.incidents.len() > 1)
        .ok_or_else(|| ApiError::not_found("Сеть"))?;
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(&format!(
        "SELECT id, title, status, {created} FROM incidents WHERE id = ANY($1) ORDER BY id DESC",
        created = ts("created_at")
    ))
    .bind(&cluster.incidents)
    .fetch_all(&st.db)
    .await?;
    let titles: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
    let title = common_title(&titles);
    let open = rows.iter().filter(|r| r.2 == "open").count();
    let incidents: Vec<Value> = rows
        .iter()
        .map(|(id, title, status, created_at)| json!({ "id": id, "title": title, "status": status, "created_at": created_at }))
        .collect();
    // Граф только этой сети: её инциденты и их индикаторы.
    let members: HashSet<i64> = cluster.incidents.iter().copied().collect();
    let edge_rows: Vec<(i64, String, String)> =
        sqlx::query_as("SELECT incident_id, type, value FROM indicators WHERE incident_id = ANY($1) ORDER BY id")
            .bind(&cluster.incidents)
            .fetch_all(&st.db)
            .await?;
    let mut degree: BTreeMap<String, (String, String, i64)> = BTreeMap::new();
    let mut edges = Vec::with_capacity(edge_rows.len());
    for (incident, kind, value) in edge_rows {
        let ind = format!("x:{kind}:{value}");
        degree.entry(ind.clone()).or_insert_with(|| (kind, value, 0)).2 += 1;
        edges.push(json!({ "source": format!("i:{incident}"), "target": ind }));
    }
    let mut nodes: Vec<Value> = rows
        .iter()
        .filter(|r| members.contains(&r.0))
        .map(|(id, title, status, _)| {
            json!({ "id": format!("i:{id}"), "kind": "incident", "ref": id, "label": title, "status": status, "network": cluster.id })
        })
        .collect();
    nodes.extend(degree.into_iter().map(|(id, (kind, value, d))| {
        json!({ "id": id, "kind": "indicator", "type": kind, "label": value, "degree": d })
    }));
    // Описание сети словами — шаблон из Analyzer Service, не вывод ИИ.
    let bridges_to: Vec<i64> = {
        let mut nets: Vec<i64> = analysis
            .bridges
            .iter()
            .filter_map(|b| b["networks"].as_array())
            .filter(|nets| nets.iter().any(|n| n.as_i64() == Some(cluster.id)))
            .flat_map(|nets| nets.iter().filter_map(Value::as_i64))
            .filter(|n| *n != cluster.id)
            .collect();
        nets.sort_unstable();
        nets.dedup();
        nets
    };
    let facts = json!({
        "title": title, "incidents": cluster.incidents.len(), "open": open,
        "indicators": cluster.indicators, "bridges_to": bridges_to,
    });
    let summary = call_service(&st, "analyzer-service", "/threat/summary", &facts)
        .await
        .and_then(|v| v["summary"].as_str().map(String::from));
    ok(json!({
        "success": true,
        "summary": summary,
        "network": { "id": cluster.id, "title": title, "incidents": cluster.incidents.len(), "open": open },
        "incidents": incidents,
        "indicators": cluster.indicators,
        "graph": { "nodes": nodes, "edges": edges },
        "source": analysis.source,
    }))
}

#[derive(Deserialize)]
pub(crate) struct PathQ {
    #[serde(default)]
    pub(crate) from: String,
    #[serde(default)]
    pub(crate) to: String,
}

/// Кратчайшая цепочка между двумя узлами: через какие индикаторы связаны два инцидента.
pub(crate) async fn find_path(State(st): State<AppState>, user: AuthUser, Query(p): Query<PathQ>) -> ApiResult {
    user.require_permission("networks.view")?;
    let edges = scoped_edges(&st,&user).await?;
    let known = |id: &str| edges.iter().any(|(i, k, v)| format!("i:{i}") == id || format!("x:{k}:{v}") == id);
    if !known(&p.from) || !known(&p.to) {
        return Err(ApiError::not_found("Узел графа"));
    }
    let body = json!({ "edges": edges_json(&edges), "from": p.from, "to": p.to });
    let (path, source) = match call_service_within(&st, "graph-service", "/graph/path", &body, Duration::from_secs(10)).await {
        Some(v) => (
            v["path"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()),
            "graph-service",
        ),
        None => (bfs_path(&edges, &p.from, &p.to), "core"),
    };
    let Some(path) = path else {
        return ok(json!({ "success": true, "path": null, "source": source }));
    };
    if path.iter().any(|node|!known(node)) {return Err(ApiError::new(StatusCode::BAD_GATEWAY,"invalid_path","Путь содержит недоступные узлы"));}
    let ids: Vec<i64> = path.iter().filter_map(|n| n.strip_prefix("i:")?.parse().ok()).collect();
    let rows: Vec<(i64, String, String)> = sqlx::query_as("SELECT id, title, status FROM incidents WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_all(&st.db)
        .await?;
    let info: HashMap<i64, (String, String)> = rows.into_iter().map(|(id, t, s)| (id, (t, s))).collect();
    let steps: Vec<Value> = path
        .iter()
        .map(|n| match n.strip_prefix("i:").and_then(|x| x.parse::<i64>().ok()) {
            Some(id) => {
                let (title, status) = info.get(&id).cloned().unwrap_or_default();
                json!({ "id": n, "kind": "incident", "ref": id, "label": title, "status": status })
            }
            None => {
                let rest = n.strip_prefix("x:").unwrap_or(n);
                let (kind, value) = rest.split_once(':').unwrap_or((rest, ""));
                json!({ "id": n, "kind": "indicator", "type": kind, "label": value })
            }
        })
        .collect();
    ok(json!({ "success": true, "path": steps, "source": source }))
}

/// Запасной поиск пути в ширину, когда Graph Engine недоступен.
pub(crate) fn bfs_path(edges: &[(i64, String, String)], from: &str, to: &str) -> Option<Vec<String>> {
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    for (i, k, v) in edges {
        let (a, b) = (format!("i:{i}"), format!("x:{k}:{v}"));
        adj.entry(a.clone()).or_default().push(b.clone());
        adj.entry(b).or_default().push(a);
    }
    let mut prev: HashMap<String, String> = HashMap::new();
    let mut queue = VecDeque::from([from.to_string()]);
    let mut seen: HashSet<String> = HashSet::from([from.to_string()]);
    while let Some(v) = queue.pop_front() {
        if v == to {
            let mut path = vec![v.clone()];
            let mut cur = v;
            while let Some(p) = prev.get(&cur) {
                path.push(p.clone());
                cur = p.clone();
            }
            path.reverse();
            return Some(path);
        }
        for w in adj.get(&v).into_iter().flatten() {
            if seen.insert(w.clone()) {
                prev.insert(w.clone(), v.clone());
                queue.push_back(w.clone());
            }
        }
    }
    None
}

pub(crate) async fn health() -> ApiResult {
    ok(json!({ "success": true, "service": "tip-core", "version": env!("CARGO_PKG_VERSION") }))
}

pub(crate) async fn api_not_found() -> ApiError {
    ApiError::not_found("Маршрут API")
}

