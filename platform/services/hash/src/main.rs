//! Hash Service: SHA-256 отпечатки индикаторов.
//! POST /api/v1/hash  {"items":[{"type":"phone","value":"+7777..."}]}
//!   -> {"success":true,"hashes":["<sha256>", ...]}  (в том же порядке)

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tip_service_kit::error;

#[derive(Deserialize)]
struct Item {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Deserialize)]
struct HashIn {
    items: Vec<Item>,
}

fn fingerprint(kind: &str, value: &str) -> String {
    Sha256::digest(format!("{kind}:{value}").as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

async fn hash(Json(input): Json<HashIn>) -> Response {
    if input.items.len() > 1000 {
        return error(StatusCode::BAD_REQUEST, "bad_request", "Не больше 1000 значений за раз");
    }
    let hashes: Vec<String> = input.items.iter().map(|i| fingerprint(&i.kind, &i.value)).collect();
    Json(json!({ "success": true, "hashes": hashes })).into_response()
}

#[tokio::main]
async fn main() {
    let api = Router::new().route("/hash", post(hash));
    tip_service_kit::serve("hash-service", "127.0.0.1:8101", api).await;
}

#[cfg(test)]
mod tests {
    use super::fingerprint;

    #[test]
    fn known_vector() {
        // sha256("phone:+77771234567")
        assert_eq!(fingerprint("phone", "+77771234567").len(), 64);
        assert_eq!(fingerprint("a", "b"), fingerprint("a", "b"));
        assert_ne!(fingerprint("phone", "1"), fingerprint("email", "1"));
        // sha256("a:b") посчитан отдельно утилитой sha256sum
        assert_eq!(
            fingerprint("a", "b"),
            "6783a31eabf68ccc0660f935c0826282bdd2241f3a80a9f2d10d59aea9ebb5d8"
        );
    }
}
