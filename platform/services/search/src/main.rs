//! Search Service: поиск совпадений индикаторов между инцидентами.
//! Своей базы нет: ядро присылает индикаторы инцидента и кандидатов.
//!
//! POST /api/v1/search/matches
//!   {"incident_id":2,
//!    "indicators":[{"type":"domain","value":"example.kz"}],
//!    "candidates":[{"incident_id":1,"type":"domain","value":"examp1e.kz"}]}
//!   -> {"success":true,"incident_id":2,"matches":[
//!        {"incident_id":1,"confidence":0.8,
//!         "shared":[{"type":"domain","value":"examp1e.kz","matched":"example.kz","reason":"similar_domain"}]}]}

use std::collections::BTreeMap;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tip_service_kit::error;

#[derive(Deserialize)]
struct Indicator {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
struct Candidate {
    incident_id: i64,
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
struct SearchIn {
    incident_id: i64,
    indicators: Vec<Indicator>,
    candidates: Vec<Candidate>,
}

#[derive(Serialize, Debug, PartialEq)]
struct Shared {
    #[serde(rename = "type")]
    kind: String,
    value: String,
    matched: String,
    reason: &'static str,
}

#[derive(Serialize, Debug)]
struct Match {
    incident_id: i64,
    confidence: f64,
    shared: Vec<Shared>,
}

/// Хост из домена или ссылки: без схемы, пути, порта и www.
fn host(kind: &str, value: &str) -> Option<String> {
    if kind != "domain" && kind != "url" {
        return None;
    }
    let lower = value.to_lowercase();
    let rest = lower.split("://").last()?;
    let h = rest.split(['/', '?', '#', ':']).next()?;
    let h = h.strip_prefix("www.").unwrap_or(h);
    (!h.is_empty()).then(|| h.to_string())
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur.push((prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Насколько два индикатора похожи: (уверенность, причина).
fn score(a: &Indicator, kind: &str, value: &str) -> Option<(f64, &'static str)> {
    if a.kind == kind && a.value == value {
        return Some((1.0, "exact"));
    }
    let (ha, hb) = (host(&a.kind, &a.value)?, host(kind, value)?);
    if ha == hb {
        return Some((0.7, "same_host"));
    }
    // Подделка под известный домен: отличие в 1–2 символа (examp1e.kz).
    let dist = levenshtein(&ha, &hb);
    if ha.chars().count().min(hb.chars().count()) >= 6 && (1..=2).contains(&dist) {
        return Some((0.8, "similar_domain"));
    }
    None
}

fn find(input: &SearchIn) -> Vec<Match> {
    let mut by_incident: BTreeMap<i64, Match> = BTreeMap::new();
    for c in input.candidates.iter().filter(|c| c.incident_id != input.incident_id) {
        let best = input
            .indicators
            .iter()
            .filter_map(|i| score(i, &c.kind, &c.value).map(|(s, r)| (s, r, i)))
            .max_by(|x, y| x.0.total_cmp(&y.0));
        let Some((s, reason, ind)) = best else { continue };
        let m = by_incident
            .entry(c.incident_id)
            .or_insert(Match { incident_id: c.incident_id, confidence: 0.0, shared: Vec::new() });
        m.confidence = m.confidence.max(s);
        let shared = Shared { kind: c.kind.clone(), value: c.value.clone(), matched: ind.value.clone(), reason };
        if !m.shared.contains(&shared) {
            m.shared.push(shared);
        }
    }
    let mut out: Vec<Match> = by_incident.into_values().collect();
    out.sort_by(|a, b| b.confidence.total_cmp(&a.confidence).then(a.incident_id.cmp(&b.incident_id)));
    out
}

async fn matches(Json(input): Json<SearchIn>) -> Response {
    if input.indicators.len() > 1000 || input.candidates.len() > 20_000 {
        return error(StatusCode::BAD_REQUEST, "bad_request", "Слишком много индикаторов в запросе");
    }
    Json(json!({ "success": true, "incident_id": input.incident_id, "matches": find(&input) })).into_response()
}

#[tokio::main]
async fn main() {
    let api = Router::new().route("/search/matches", post(matches));
    tip_service_kit::serve("search-service", "127.0.0.1:8102", api).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ind(kind: &str, value: &str) -> Indicator {
        Indicator { kind: kind.into(), value: value.into() }
    }
    fn cand(id: i64, kind: &str, value: &str) -> Candidate {
        Candidate { incident_id: id, kind: kind.into(), value: value.into() }
    }

    #[test]
    fn levenshtein_basics() {
        assert_eq!(levenshtein("example.kz", "example.kz"), 0);
        assert_eq!(levenshtein("example.kz", "examp1e.kz"), 1);
        assert_eq!(levenshtein("kitten", "sitting"), 3);
    }

    #[test]
    fn exact_similar_and_same_host() {
        let input = SearchIn {
            incident_id: 10,
            indicators: vec![ind("phone", "+77771234567"), ind("domain", "example.kz")],
            candidates: vec![
                cand(1, "phone", "+77771234567"),
                cand(2, "domain", "examp1e.kz"),
                cand(3, "url", "https://www.example.kz/pay?id=1"),
                cand(4, "domain", "other-site.com"),
                cand(5, "phone", "+77770000000"),
                cand(10, "phone", "+77771234567"),
            ],
        };
        let m = find(&input);
        let got: Vec<(i64, f64, &str)> = m.iter().map(|x| (x.incident_id, x.confidence, x.shared[0].reason)).collect();
        assert_eq!(got, vec![(1, 1.0, "exact"), (2, 0.8, "similar_domain"), (3, 0.7, "same_host")]);
    }

    #[test]
    fn short_domains_are_not_fuzzy_matched() {
        let input = SearchIn {
            incident_id: 1,
            indicators: vec![ind("domain", "ab.kz")],
            candidates: vec![cand(2, "domain", "ac.kz")],
        };
        assert!(find(&input).is_empty());
    }

    #[test]
    fn best_confidence_wins_per_incident() {
        let input = SearchIn {
            incident_id: 1,
            indicators: vec![ind("domain", "example.kz"), ind("phone", "+77771234567")],
            candidates: vec![cand(2, "domain", "examp1e.kz"), cand(2, "phone", "+77771234567")],
        };
        let m = find(&input);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].confidence, 1.0);
        assert_eq!(m[0].shared.len(), 2);
    }
}
