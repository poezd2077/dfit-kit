//! Graph Engine: анализ графа «инцидент — индикатор».
//! Своей базы нет: ядро присылает связи, сервис считает и отвечает.
//!
//! POST /api/v1/graph/analyze  {"edges":[{"incident_id":1,"type":"phone","value":"+7…"}]}
//!   -> сети (сообщества, алгоритм Louvain), ключевые индикаторы (посредничество), мосты между сетями
//! POST /api/v1/graph/path     {"edges":[…],"from":"i:1","to":"i:9"}
//!   -> кратчайшая цепочка узлов между двумя точками

use std::collections::{BTreeMap, HashMap, VecDeque};

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tip_service_kit::error;

const MAX_EDGES: usize = 200_000;
/// На графах крупнее посредничество считаем по выборке вершин, иначе слишком долго.
const EXACT_BETWEENNESS_NODES: usize = 6_000;
const SAMPLE_SOURCES: usize = 600;

#[derive(Deserialize)]
struct Edge {
    incident_id: i64,
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
struct AnalyzeIn {
    edges: Vec<Edge>,
}

#[derive(Deserialize)]
struct PathIn {
    edges: Vec<Edge>,
    from: String,
    to: String,
}

/// Граф в виде списков соседей. Узлы: инциденты «i:12» и индикаторы «x:phone:+7…».
struct Graph {
    ids: Vec<String>,
    adj: Vec<Vec<usize>>,
}

impl Graph {
    fn build(edges: &[Edge]) -> Graph {
        let mut index: BTreeMap<String, usize> = BTreeMap::new();
        // BTreeMap даёт один и тот же порядок узлов при любом порядке связей:
        // результат не зависит от того, как ядро отсортировало данные.
        for e in edges {
            index.entry(format!("i:{}", e.incident_id)).or_insert(0);
            index.entry(format!("x:{}:{}", e.kind, e.value)).or_insert(0);
        }
        let ids: Vec<String> = index.keys().cloned().collect();
        for (n, v) in index.values_mut().enumerate() {
            *v = n;
        }
        let mut adj = vec![Vec::new(); ids.len()];
        for e in edges {
            let a = index[&format!("i:{}", e.incident_id)];
            let b = index[&format!("x:{}:{}", e.kind, e.value)];
            if !adj[a].contains(&b) {
                adj[a].push(b);
                adj[b].push(a);
            }
        }
        for list in &mut adj {
            list.sort_unstable();
        }
        Graph { ids, adj }
    }

    fn is_incident(&self, n: usize) -> bool {
        self.ids[n].starts_with("i:")
    }
}

/// Сообщества по алгоритму Louvain: узлы переходят в сообщество соседей, пока
/// растёт модулярность, затем сообщества склеиваются в узлы и всё повторяется.
fn louvain(adj: &[Vec<usize>]) -> Vec<usize> {
    let n = adj.len();
    // Взвешенный граф текущего уровня; сначала все веса равны 1.
    let mut graph: Vec<HashMap<usize, f64>> =
        adj.iter().map(|list| list.iter().map(|&j| (j, 1.0)).collect()).collect();
    let mut member: Vec<usize> = (0..n).collect(); // исходный узел -> узел текущего уровня

    loop {
        let size = graph.len();
        let degree: Vec<f64> = graph
            .iter()
            .enumerate()
            .map(|(i, nb)| nb.iter().map(|(&j, &w)| if j == i { 2.0 * w } else { w }).sum())
            .collect();
        let m2: f64 = degree.iter().sum();
        if m2 == 0.0 {
            break;
        }
        let mut comm: Vec<usize> = (0..size).collect();
        let mut total = degree.clone();
        let mut moved_any = false;
        for _ in 0..50 {
            let mut moved = false;
            for i in 0..size {
                let own = comm[i];
                let mut links: BTreeMap<usize, f64> = BTreeMap::new();
                for (&j, &w) in &graph[i] {
                    if j != i {
                        *links.entry(comm[j]).or_insert(0.0) += w;
                    }
                }
                total[own] -= degree[i];
                let mut best = own;
                let mut best_gain = links.get(&own).copied().unwrap_or(0.0) - total[own] * degree[i] / m2;
                for (&c, &w) in &links {
                    let gain = w - total[c] * degree[i] / m2;
                    if gain > best_gain + 1e-12 {
                        best = c;
                        best_gain = gain;
                    }
                }
                total[best] += degree[i];
                if best != own {
                    comm[i] = best;
                    moved = true;
                    moved_any = true;
                }
            }
            if !moved {
                break;
            }
        }
        if !moved_any {
            break;
        }
        // Перенумеровываем сообщества подряд и склеиваем их в узлы следующего уровня.
        let mut renumber: BTreeMap<usize, usize> = BTreeMap::new();
        for &c in &comm {
            let next = renumber.len();
            renumber.entry(c).or_insert(next);
        }
        let comm: Vec<usize> = comm.iter().map(|c| renumber[c]).collect();
        let mut merged: Vec<HashMap<usize, f64>> = vec![HashMap::new(); renumber.len()];
        for (i, nb) in graph.iter().enumerate() {
            for (&j, &w) in nb {
                // Каждое ребро i—j лежит в списках обоих узлов: внутреннее ребро
                // сообщества после склейки считаем один раз, а не дважды.
                let (a, b) = (comm[i], comm[j]);
                if a == b && i != j {
                    *merged[a].entry(a).or_insert(0.0) += w / 2.0;
                } else {
                    *merged[a].entry(b).or_insert(0.0) += w;
                }
            }
        }
        for m in &mut member {
            *m = comm[*m];
        }
        if merged.len() == size {
            break;
        }
        graph = merged;
    }
    member
}

/// Посредничество (алгоритм Брандеса): через какие узлы проходит больше всего
/// кратчайших путей. Высокое значение — узел связывает разные части сети.
fn betweenness(adj: &[Vec<usize>]) -> Vec<f64> {
    let n = adj.len();
    let mut score = vec![0.0; n];
    let sources: Vec<usize> = if n <= EXACT_BETWEENNESS_NODES {
        (0..n).collect()
    } else {
        (0..SAMPLE_SOURCES).map(|k| k * n / SAMPLE_SOURCES).collect()
    };
    let mut dist = vec![-1i32; n];
    let mut sigma = vec![0.0f64; n];
    let mut delta = vec![0.0f64; n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &s in &sources {
        let mut order = Vec::new();
        let mut queue = VecDeque::from([s]);
        dist[s] = 0;
        sigma[s] = 1.0;
        while let Some(v) = queue.pop_front() {
            order.push(v);
            for &w in &adj[v] {
                if dist[w] < 0 {
                    dist[w] = dist[v] + 1;
                    queue.push_back(w);
                }
                if dist[w] == dist[v] + 1 {
                    sigma[w] += sigma[v];
                    preds[w].push(v);
                }
            }
        }
        for &w in order.iter().rev() {
            for &v in &preds[w] {
                delta[v] += sigma[v] / sigma[w] * (1.0 + delta[w]);
            }
            if w != s {
                score[w] += delta[w];
            }
        }
        for &v in &order {
            dist[v] = -1;
            sigma[v] = 0.0;
            delta[v] = 0.0;
            preds[v].clear();
        }
    }
    let scale = n as f64 / sources.len().max(1) as f64;
    for s in &mut score {
        *s *= scale;
    }
    score
}

/// Кратчайший путь поиском в ширину.
fn shortest_path(adj: &[Vec<usize>], from: usize, to: usize) -> Option<Vec<usize>> {
    let mut prev = vec![usize::MAX; adj.len()];
    let mut seen = vec![false; adj.len()];
    let mut queue = VecDeque::from([from]);
    seen[from] = true;
    while let Some(v) = queue.pop_front() {
        if v == to {
            let mut path = vec![to];
            let mut cur = to;
            while cur != from {
                cur = prev[cur];
                path.push(cur);
            }
            path.reverse();
            return Some(path);
        }
        for &w in &adj[v] {
            if !seen[w] {
                seen[w] = true;
                prev[w] = v;
                queue.push_back(w);
            }
        }
    }
    None
}

fn indicator_json(id: &str) -> (String, String) {
    // «x:тип:значение» — значение может содержать двоеточия (ссылки).
    let rest = id.strip_prefix("x:").unwrap_or(id);
    let (kind, value) = rest.split_once(':').unwrap_or((rest, ""));
    (kind.to_string(), value.to_string())
}

fn analyze_graph(g: &Graph) -> Value {
    let member = louvain(&g.adj);
    let between = betweenness(&g.adj);

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (node, &c) in member.iter().enumerate() {
        groups.entry(c).or_default().push(node);
    }
    // Номер сети — наименьший номер инцидента в ней: он не меняется, пока сеть та же.
    let mut network_of: HashMap<usize, i64> = HashMap::new();
    let mut clusters = Vec::new();
    for (c, nodes) in &groups {
        let incidents: Vec<i64> = nodes
            .iter()
            .filter(|&&n| g.is_incident(n))
            .filter_map(|&n| g.ids[n][2..].parse().ok())
            .collect();
        let Some(&id) = incidents.iter().min() else { continue };
        network_of.insert(*c, id);
        // Вес считаем относительно самого сильного индикатора этой же сети:
        // так видно, кто держит сеть, даже если она небольшая.
        let local_max = nodes
            .iter()
            .filter(|&&n| !g.is_incident(n))
            .map(|&n| between[n])
            .fold(0.0f64, f64::max)
            .max(1e-9);
        let mut indicators: Vec<(f64, Value)> = nodes
            .iter()
            .filter(|&&n| !g.is_incident(n))
            .map(|&n| {
                let (kind, value) = indicator_json(&g.ids[n]);
                // Мост: индикатор встречается в инцидентах из других сетей.
                let outside = g.adj[n].iter().filter(|&&m| member[m] != *c).count();
                let item = json!({
                    "type": kind, "value": value, "degree": g.adj[n].len(),
                    "betweenness": (between[n] / local_max * 1000.0).round() / 1000.0,
                    "bridge": outside > 0,
                });
                (between[n], item)
            })
            .collect();
        indicators.sort_by(|a, b| {
            b.0.total_cmp(&a.0).then_with(|| a.1["value"].as_str().cmp(&b.1["value"].as_str()))
        });
        let mut sorted = incidents.clone();
        sorted.sort_unstable();
        clusters.push(json!({
            "id": id,
            "incidents": sorted,
            "indicators": indicators.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
        }));
    }
    clusters.sort_by(|a, b| {
        let size = |v: &Value| v["incidents"].as_array().map_or(0, Vec::len);
        size(b).cmp(&size(a)).then_with(|| a["id"].as_i64().cmp(&b["id"].as_i64()))
    });

    // Мосты между сетями: индикаторы, чьи инциденты лежат больше чем в одной сети.
    let mut bridges = Vec::new();
    for (n, id) in g.ids.iter().enumerate() {
        if g.is_incident(n) {
            continue;
        }
        let mut nets: Vec<i64> = g.adj[n].iter().filter_map(|m| network_of.get(&member[*m]).copied()).collect();
        nets.sort_unstable();
        nets.dedup();
        if nets.len() > 1 {
            let (kind, value) = indicator_json(id);
            bridges.push(json!({ "type": kind, "value": value, "networks": nets, "degree": g.adj[n].len() }));
        }
    }
    bridges.sort_by(|a, b| {
        b["degree"].as_u64().cmp(&a["degree"].as_u64()).then_with(|| a["value"].as_str().cmp(&b["value"].as_str()))
    });

    json!({
        "success": true,
        "nodes": g.ids.len(),
        "clusters": clusters,
        "bridges": bridges,
        "betweenness_exact": g.ids.len() <= EXACT_BETWEENNESS_NODES,
    })
}

async fn analyze(Json(input): Json<AnalyzeIn>) -> Response {
    if input.edges.len() > MAX_EDGES {
        return error(StatusCode::BAD_REQUEST, "bad_request", "Слишком много связей в запросе");
    }
    // Расчёт тяжёлый: уводим его с потоков, которые принимают запросы.
    let result = tokio::task::spawn_blocking(move || analyze_graph(&Graph::build(&input.edges))).await;
    match result {
        Ok(v) => Json(v).into_response(),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Сбой расчёта графа"),
    }
}

async fn path(Json(input): Json<PathIn>) -> Response {
    if input.edges.len() > MAX_EDGES {
        return error(StatusCode::BAD_REQUEST, "bad_request", "Слишком много связей в запросе");
    }
    let g = Graph::build(&input.edges);
    let find = |id: &str| g.ids.binary_search_by(|x| x.as_str().cmp(id)).ok();
    let (Some(from), Some(to)) = (find(&input.from), find(&input.to)) else {
        return error(StatusCode::NOT_FOUND, "not_found", "Узел: не найдено");
    };
    let found = shortest_path(&g.adj, from, to).map(|p| p.into_iter().map(|n| g.ids[n].clone()).collect::<Vec<_>>());
    Json(json!({ "success": true, "path": found })).into_response()
}

#[tokio::main]
async fn main() {
    let api = Router::new().route("/graph/analyze", post(analyze)).route("/graph/path", post(path));
    tip_service_kit::serve("graph-service", "127.0.0.1:8103", api).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(incident_id: i64, kind: &str, value: &str) -> Edge {
        Edge { incident_id, kind: kind.into(), value: value.into() }
    }

    /// Две сети по 4 инцидента вокруг своих доменов и телефонов, между ними один общий номер.
    fn two_rings() -> Vec<Edge> {
        let mut e = Vec::new();
        for i in 1..=4 {
            e.push(edge(i, "domain", "ring-a.test"));
            e.push(edge(i, "phone", "+7700-a"));
        }
        for i in 11..=14 {
            e.push(edge(i, "domain", "ring-b.test"));
            e.push(edge(i, "phone", "+7700-b"));
        }
        e.push(edge(4, "phone", "+7700-bridge"));
        e.push(edge(11, "phone", "+7700-bridge"));
        e.push(edge(99, "email", "alone@x.test")); // одиночный случай
        e
    }

    #[test]
    fn finds_two_networks_and_the_bridge() {
        let v = analyze_graph(&Graph::build(&two_rings()));
        let clusters = v["clusters"].as_array().unwrap();
        let sizes: Vec<(i64, usize)> = clusters
            .iter()
            .map(|c| (c["id"].as_i64().unwrap(), c["incidents"].as_array().unwrap().len()))
            .collect();
        assert_eq!(sizes, vec![(1, 4), (11, 4), (99, 1)]);
        assert_eq!(clusters[0]["incidents"], json!([1, 2, 3, 4]));
        assert_eq!(clusters[1]["incidents"], json!([11, 12, 13, 14]));

        // Самый весомый индикатор каждой сети получает 1.0, остальные — долю от него.
        for c in &clusters[..2] {
            let weights: Vec<f64> = c["indicators"].as_array().unwrap().iter().map(|i| i["betweenness"].as_f64().unwrap()).collect();
            assert_eq!(weights[0], 1.0, "{weights:?}");
            assert!(weights.iter().all(|w| (0.0..=1.0).contains(w)), "{weights:?}");
        }
        let bridges = v["bridges"].as_array().unwrap();
        assert_eq!(bridges.len(), 1);
        assert_eq!(bridges[0]["value"], "+7700-bridge");
        assert_eq!(bridges[0]["networks"], json!([1, 11]));
    }

    #[test]
    fn bridge_has_the_highest_betweenness() {
        let g = Graph::build(&two_rings());
        let b = betweenness(&g.adj);
        let top = (0..g.ids.len()).max_by(|&x, &y| b[x].total_cmp(&b[y])).unwrap();
        assert!(["x:phone:+7700-bridge", "i:4", "i:11"].contains(&g.ids[top].as_str()), "{}", g.ids[top]);
        let alone = g.ids.iter().position(|x| x == "i:99").unwrap();
        assert_eq!(b[alone], 0.0);
    }

    #[test]
    fn result_does_not_depend_on_edge_order() {
        let mut reversed = two_rings();
        reversed.reverse();
        assert_eq!(analyze_graph(&Graph::build(&two_rings())), analyze_graph(&Graph::build(&reversed)));
    }

    #[test]
    fn shortest_path_goes_through_the_bridge() {
        let g = Graph::build(&two_rings());
        let at = |id: &str| g.ids.iter().position(|x| x == id).unwrap();
        let p: Vec<&str> = shortest_path(&g.adj, at("i:1"), at("i:13"))
            .unwrap()
            .into_iter()
            .map(|n| g.ids[n].as_str())
            .collect();
        assert_eq!(p.first(), Some(&"i:1"));
        assert_eq!(p.last(), Some(&"i:13"));
        assert!(p.contains(&"x:phone:+7700-bridge"));
        assert_eq!(p.len(), 7); // i:1 — индикатор — i:4 — мост — i:11 — индикатор — i:13
        assert!(shortest_path(&g.adj, at("i:1"), at("i:99")).is_none());
        assert_eq!(shortest_path(&g.adj, at("i:1"), at("i:1")), Some(vec![at("i:1")]));
    }

    #[test]
    fn empty_graph_and_urls_with_colons() {
        let v = analyze_graph(&Graph::build(&[]));
        assert_eq!(v["clusters"], json!([]));
        let v = analyze_graph(&Graph::build(&[edge(1, "url", "https://a.test:8080/p"), edge(2, "url", "https://a.test:8080/p")]));
        assert_eq!(v["clusters"][0]["indicators"][0]["value"], "https://a.test:8080/p");
        assert_eq!(v["clusters"][0]["indicators"][0]["type"], "url");
    }
}
