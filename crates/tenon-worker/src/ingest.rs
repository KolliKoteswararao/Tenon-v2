//! `POST /v1/ingest`: decision receipts from CI and gateways. Only the listed
//! fields are accepted, free text is cleaned and redacted, and each event is
//! appended to the worker's own signed chain.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use tenon_protocol::canonical::sha256_hex;
use tenon_protocol::handshake::valid_client_id;
use tenon_protocol::receipt::{Decision, Event};
use tenon_protocol::sanitize::strip_hidden;
use tenon_protocol::taint::TaintState;
use tenon_scanner::secrets;

use crate::api::{ApiError, AppState, json_response};

const MAX_RECEIPTS: usize = 500;
const MAX_DETAIL_CHARS: usize = 2000;

pub(crate) struct IngestToken {
    org: String,
    sha256: String,
}

impl IngestToken {
    pub fn parse(entry: &str) -> Result<Self, String> {
        let (org, hash) = entry.trim().split_once(':').unwrap_or(("default", entry));
        let hash = hash.trim().to_ascii_lowercase();
        if !valid_client_id(org) || hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("ingest tokens are `org:<sha256 of the token, 64 hex characters>`".into());
        }
        Ok(Self {
            org: org.to_string(),
            sha256: hash,
        })
    }
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Source {
    Ci,
    Gateway,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    source: Source,
    receipts: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    timestamp_ms: u64,
    session_id: String,
    client_id: String,
    tool: Option<String>,
    decision: Decision,
    taint: TaintState,
    request_sha256: String,
    #[serde(default)]
    detail: String,
}

fn clean(text: &str, limit: usize) -> String {
    secrets::redact(&strip_hidden(text).0)
        .chars()
        .take(limit)
        .collect()
}

fn event(org: &str, source: Source, item: Item) -> Result<Event, ApiError> {
    let invalid = |field: &str| ApiError::bad_request("invalid_receipt", format!("bad `{field}`"));
    if !valid_client_id(&item.session_id) {
        return Err(invalid("session_id"));
    }
    if !valid_client_id(&item.client_id) {
        return Err(invalid("client_id"));
    }
    if item.request_sha256.len() != 64
        || !item.request_sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid("request_sha256"));
    }
    let source = match source {
        Source::Ci => "ci",
        Source::Gateway => "gateway",
    };
    Ok(Event {
        timestamp_ms: item.timestamp_ms,
        session_id: clean(&item.session_id, 128),
        client_id: format!("{org}/{source}:{}", clean(&item.client_id, 128)),
        tool: item.tool.map(|t| clean(&t, 128)),
        decision: item.decision,
        taint: item.taint,
        request_sha256: item.request_sha256.to_ascii_lowercase(),
        detail: clean(&item.detail, MAX_DETAIL_CHARS),
    })
}

async fn accept(state: &AppState, headers: &HeaderMap, body: &[u8]) -> Result<Value, ApiError> {
    if state.ingest_tokens.is_empty() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ingest_disabled",
            "set TENON_INGEST_TOKEN_SHA256 to accept receipts",
        ));
    }
    // Only hashes are held, so only hashes are compared.
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|token| sha256_hex(token.trim().as_bytes()));
    let org = presented
        .and_then(|hash| state.ingest_tokens.iter().find(|t| t.sha256 == hash))
        .map(|t| t.org.clone())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "a valid bearer token is required",
            )
        })?;
    let batch: Batch = serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request("invalid_receipt", e.to_string()))?;
    if !(1..=MAX_RECEIPTS).contains(&batch.receipts.len()) {
        return Err(ApiError::bad_request(
            "invalid_receipt",
            "send between 1 and 500 receipts",
        ));
    }
    // Everything is validated before anything is written.
    let events = batch
        .receipts
        .into_iter()
        .map(|item| event(&org, batch.source, item))
        .collect::<Result<Vec<_>, _>>()?;
    let accepted = events.len();
    let mut first_seq = None;
    let mut head = None;
    for event in events {
        let receipt = state
            .ingest_log
            .append(event)
            .await
            .map_err(ApiError::internal)?;
        first_seq.get_or_insert(receipt.body.seq);
        head = Some((receipt.body.seq, receipt.hash));
    }
    eprintln!("tenon-worker: ingest org={org}: {accepted} receipts");
    let (last_seq, head_hash) = head.map_or((None, None), |(s, h)| (Some(s), Some(h)));
    Ok(json!({
        "accepted": accepted,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "head_hash": head_hash,
        "kid": state.kid,
    }))
}

pub(crate) async fn ingest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match accept(&state, &headers, &body).await {
        Ok(value) => json_response(StatusCode::ACCEPTED, &value),
        Err(error) => {
            eprintln!("tenon-worker: ingest refused: {}", error.code);
            error.into_response()
        }
    }
}
