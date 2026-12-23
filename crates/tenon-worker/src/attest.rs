//! `GET /v1/attest/demo`: a real 3-way handshake, run now, for the demo Trust
//! Center. Both ends live in this process, and the response says so.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tenon_protocol::crypto::{KeyRing, Keypair};
use tenon_protocol::handshake::{ClientHandshake, ServerGate};
use tenon_protocol::lock::{DriftMode, McpLock};
use tenon_protocol::now_ms;
use tenon_protocol::store::{InMemoryStore, Scope};

use crate::api::{ApiError, json_response};

const CLIENT_ID: &str = "tenon-security-demo";

/// The tools of the `hardened-mcp-server` sample.
fn tools() -> [Value; 2] {
    let tool = |name: &str, description: &str, field: &str| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {"type": "object", "properties": {field: {"type": "string"}}},
        })
    };
    [
        tool("read_file", "Read a workspace file", "path"),
        tool("git_log", "Show history", "ref"),
    ]
}

async fn handshake() -> Result<Value, ApiError> {
    let failed = |e: &dyn std::fmt::Display| ApiError::internal(format!("attestation: {e}"));
    let client = Keypair::generate().map_err(|e| failed(&e))?;
    let scope = BTreeSet::from([Scope::Read]);
    let gate = ServerGate::new(
        Keypair::generate().map_err(|e| failed(&e))?,
        Arc::new(InMemoryStore::default()),
        scope.clone(),
    );
    gate.clients.register(CLIENT_ID, client.public_key());
    let lock = McpLock::from_tools(&tools()).map_err(|e| failed(&e))?;
    let lock_hash = lock.lock_hash().map_err(|e| failed(&e))?;

    let now = now_ms();
    let started = ClientHandshake::start(
        CLIENT_ID,
        &client,
        lock.clone(),
        DriftMode::Strict,
        scope,
        now,
    )
    .map_err(|e| failed(&e))?;
    let syn = started.syn().clone();
    let syn_ack = gate
        .accept_syn(&syn, &lock, now)
        .await
        .map_err(|e| failed(&e))?;
    let server_key = gate.keypair().public_key();
    let (ack, session) = started
        .on_syn_ack(&syn_ack, &KeyRing::new(server_key.clone()), &client, now)
        .map_err(|e| failed(&e))?;
    gate.accept_ack(&ack, now).await.map_err(|e| failed(&e))?;

    let step = |phase: &str, kid: &str, signature: &str| json!({"phase": phase, "kid": kid, "signature": signature});
    Ok(json!({
        "attested_at_ms": now,
        "scope": "in_process_demo",
        "client_id": CLIENT_ID,
        "client_public_key": client.public_key().to_hex(),
        "server_public_key": server_key.to_hex(),
        "server_kid": server_key.kid(),
        "session_id": session.session_id,
        "lock_hash": lock_hash,
        "lock": lock,
        "steps": [
            step("SYN", &syn.kid, &syn.signature),
            step("SYN-ACK", &syn_ack.kid, &syn_ack.signature),
            step("ACK", &ack.kid, &ack.signature),
        ],
    }))
}

pub(crate) async fn demo() -> Response {
    match handshake().await {
        Ok(value) => json_response(StatusCode::OK, &value),
        Err(error) => error.into_response(),
    }
}
