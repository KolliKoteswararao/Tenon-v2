//! `POST /v1/analyze/config`: audit a pasted `.mcp.json`. The body is the file
//! itself, so finding line numbers match what the user pasted. Nothing is
//! stored or logged.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tenon_protocol::now_ms;
use tenon_proxy::config::wrap_json;
use tenon_scanner::{SourceFile, scan_files};

use crate::api::{ApiError, AppState, json_response};
use crate::scan::rfc3339;

const MAX_CONFIG_BYTES: usize = 256 * 1024;

fn audit(body: &[u8]) -> Result<Value, ApiError> {
    let invalid = |message: &str| ApiError::bad_request("invalid_config", message);
    if body.len() > MAX_CONFIG_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "config_too_large",
            "an MCP configuration is at most 256 KB",
        ));
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| invalid("the configuration is not UTF-8"))?
        .trim_start_matches('\u{FEFF}');
    let json: Value = serde_json::from_str(text)
        .map_err(|e| invalid(&format!("the configuration is not valid JSON: {e}")))?;
    let servers: Vec<&String> = ["mcpServers", "servers"]
        .iter()
        .filter_map(|section| json.get(section)?.as_object())
        .flatten()
        .filter(|(_, spec)| {
            ["command", "url", "serverUrl"]
                .iter()
                .any(|key| spec.get(key).is_some_and(Value::is_string))
        })
        .map(|(name, _)| name)
        .collect();
    if servers.is_empty() {
        return Err(invalid(
            "no MCP servers found: expected `mcpServers` entries with a `command` or `url`",
        ));
    }
    let count = servers.len();

    let report = scan_files(&[SourceFile::new(".mcp.json", text)]).map_err(ApiError::internal)?;
    let lock = match &report.lock {
        Some(lock) => Some(serde_json::to_string_pretty(lock).map_err(ApiError::internal)?),
        None => None,
    };
    let args = [
        "--config",
        ".mcp.json",
        "--lock",
        "mcp-lock.json",
        "--policy",
        "tenon.toml",
    ]
    .map(String::from);
    let (wrapped, names) = wrap_json(json.clone(), "tenon", &args);
    let wrapped = serde_json::to_string_pretty(&wrapped).map_err(ApiError::internal)?;
    eprintln!(
        "tenon-worker: analyze config: {count} servers, {} findings",
        report.findings.len()
    );
    Ok(json!({
        "findings": report.findings,
        "score": report.score,
        "grade": report.grade,
        "owasp_matrix": report.matrix,
        "graph": report.graph,
        "warnings": report.warnings,
        "partial": report.partial,
        "scanned_at": rfc3339(now_ms()),
        "wrapped_servers": names,
        "wrapped_mcp_json": wrapped + "\n",
        "tenon_toml": report.policy_toml,
        "mcp_lock_json": lock.map(|text| text + "\n"),
    }))
}

pub(crate) async fn config(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let audited = match state.scan_slot().await {
        Ok(_slot) => audit(&body),
        Err(error) => Err(error),
    };
    match audited {
        Ok(value) => json_response(StatusCode::OK, &value),
        Err(error) => {
            eprintln!("tenon-worker: analyze config refused: {}", error.code);
            error.into_response()
        }
    }
}
