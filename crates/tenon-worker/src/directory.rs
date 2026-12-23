//! `GET /v1/scans`: one row per cached public scan, then the built-in samples.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tenon_scanner::Severity;

use crate::api::{ApiError, AppState, json_response};
use crate::fixtures;
use crate::scan::{Payload, fixture};

/// The names the web app links to.
const SAMPLES: [&str; 4] = [
    "poisoned-mcp",
    "hardened-mcp",
    "agent-config",
    "python-agent",
];

pub(crate) fn row(payload: &Payload) -> Value {
    let report = &payload.report;
    let of = |severity| {
        report
            .findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    };
    json!({
        "owner": payload.owner,
        "repo": payload.repo,
        "source": payload.source,
        "scanned_at_ms": payload.scanned_at_ms,
        "scanned_at": payload.scanned_at,
        "grade": report.grade,
        "score": report.score,
        "trifecta": report.graph.trifecta,
        "partial": report.partial,
        "files_scanned": report.files_scanned,
        "total_repo_files": payload.total_repo_files,
        "findings": report.findings.iter().filter(|f| f.severity != Severity::Info).count(),
        "critical": of(Severity::Critical),
        "high": of(Severity::High),
    })
}

async fn samples(state: &AppState) -> Result<Vec<Value>, ApiError> {
    let mut rows = Vec::new();
    for name in SAMPLES {
        let payload = fixture(state, name).await?.ok_or_else(|| {
            ApiError::internal(format!("no sample {name} in {}", fixtures::OWNER))
        })?;
        rows.push(row(&payload));
    }
    Ok(rows)
}

pub(crate) async fn list(State(state): State<Arc<AppState>>) -> Response {
    let cached = match state.cache.public_rows() {
        Ok(rows) => rows,
        Err(error) => return ApiError::internal(error).into_response(),
    };
    match state.fixtures.get_or_try_init(|| samples(&state)).await {
        Ok(built_in) => {
            let scans: Vec<&Value> = cached.iter().chain(built_in).collect();
            json_response(StatusCode::OK, &json!({"scans": scans}))
        }
        Err(error) => error.into_response(),
    }
}
