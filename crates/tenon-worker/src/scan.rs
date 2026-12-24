//! `POST /v1/scan/stream` and `GET /v1/scans/{owner}/{repo}`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_protocol::now_ms;
use tenon_scanner::{ScanError, ScanReport, SourceFile, scan_files, secrets};
use tokio::sync::{OwnedSemaphorePermit, mpsc};

use crate::api::{ApiError, AppState, json_response, raw_json};
use crate::fixtures;
use crate::github::Progress;
use crate::repo::{RepoRef, parse_github_repo};

/// The unified result: provenance, coverage, then the scanner's report.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Payload {
    pub owner: String,
    pub repo: String,
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    pub source: &'static str,
    pub scanned_at_ms: u64,
    /// The same moment as RFC 3339.
    pub scanned_at: String,
    duration_ms: u64,
    pub total_repo_files: usize,
    eligible_files: usize,
    tree_truncated: bool,
    #[serde(flatten)]
    pub report: ScanReport,
}

/// `ms` since the epoch as `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn rfc3339(ms: u64) -> String {
    let seconds = ms / 1000;
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Civil date from a day count, counting years from March.
    let z = days + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// The slot is held until the CPU work ends, even if the caller stops waiting.
async fn run_scanner(
    files: Vec<SourceFile>,
    slot: OwnedSemaphorePermit,
) -> Result<ScanReport, ApiError> {
    // Scanning is CPU work and must not stall the other requests.
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        scan_files(&files)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|error| match error {
        ScanError::NothingToScan => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "nothing_to_scan",
            error.to_string(),
        ),
        ScanError::Io { .. } => ApiError::internal(error),
    })
}

fn millis(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn progress_event(stage: &str, done: usize, total: usize, message: &str) -> Event {
    event(
        "progress",
        &json!({"stage": stage, "done": done, "total": total, "message": message}),
    )
}

fn event(name: &str, data: &Value) -> Event {
    // `Value` renders on one line, which is what an SSE data field needs.
    Event::default().event(name).data(data.to_string())
}

async fn scan_github(
    state: &AppState,
    target: &RepoRef,
    events: &mpsc::Sender<Event>,
    slot: OwnedSemaphorePermit,
) -> Result<Arc<Payload>, ApiError> {
    let started = Instant::now();
    // A slow reader misses some progress ticks, never the result.
    let report_progress = |progress| {
        let event = match progress {
            Progress::Listing => progress_event("listing", 0, 0, "Listing repository files"),
            Progress::Downloading { done, total } => {
                progress_event("downloading", done, total, "Downloading files")
            }
        };
        let _ = events.try_send(event);
    };
    let snapshot = state.github.fetch(target, &report_progress).await?;
    let fetch_ms = millis(started);
    let fetched = snapshot.files.len();
    let _ = events.try_send(progress_event("scanning", 0, fetched, "Running rules"));

    let scanning = Instant::now();
    let mut report = run_scanner(snapshot.files, slot).await?;
    eprintln!(
        "tenon-worker: scan {}/{} timing: fetch_ms={fetch_ms} scan_ms={}",
        target.owner,
        target.repo,
        millis(scanning),
    );
    report.files_skipped_non_production = snapshot.non_production_files;
    // Anything eligible that was not scanned makes the report partial.
    report.partial |= snapshot.tree_truncated
        || !snapshot.oversized.is_empty()
        || fetched < snapshot.eligible_files;
    for path in snapshot.oversized {
        report
            .warnings
            .push(format!("{path}: larger than 1 MB, not scanned"));
    }
    for path in snapshot.unreadable {
        report
            .warnings
            .push(format!("{path}: not UTF-8 text, not scanned"));
    }
    if snapshot.capped > 0 {
        report.warnings.push(format!(
            "{} files over the file count or total size limit were not scanned",
            snapshot.capped
        ));
    }
    if let Some(subpath) = &target.subpath {
        report.warnings.push(format!(
            "`{subpath}` was ignored: the whole repository was scanned"
        ));
    }
    if snapshot.tree_truncated {
        report
            .warnings
            .push("GitHub truncated the file listing of this repository".into());
    }
    let scanned_at_ms = now_ms();
    Ok(Arc::new(Payload {
        owner: target.owner.clone(),
        repo: target.repo.clone(),
        git_ref: target.git_ref.clone(),
        source: "github",
        scanned_at_ms,
        scanned_at: rfc3339(scanned_at_ms),
        duration_ms: millis(started),
        total_repo_files: snapshot.total_repo_files,
        eligible_files: snapshot.eligible_files,
        tree_truncated: snapshot.tree_truncated,
        report,
    }))
}

#[derive(Deserialize)]
struct ScanRequest {
    repo: String,
}

pub(crate) async fn stream(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(error) = state.may_scan(&headers) {
        return error.into_response();
    }
    let parsed = serde_json::from_slice::<ScanRequest>(&body)
        .map_err(|_| ApiError::bad_request("invalid_request", r#"send {"repo": "owner/repo"}"#))
        .and_then(|request| {
            parse_github_repo(&request.repo).map_err(|error| {
                let shown: String = secrets::redact(&request.repo).chars().take(120).collect();
                eprintln!("tenon-worker: scan refused {shown:?}: {error}");
                ApiError::bad_request("invalid_repository", error.to_string())
            })
        });
    let target = match parsed {
        Ok(target) => target,
        Err(error) => return error.into_response(),
    };
    let name = format!("{}/{}", target.owner, target.repo);
    let git_ref = target.git_ref.clone().unwrap_or_else(|| "HEAD".into());
    eprintln!("tenon-worker: scan {name} ref={git_ref}");

    let slot = match state.scan_slot().await {
        Ok(slot) => slot,
        Err(error) => return error.into_response(),
    };
    let (events, receiver) = mpsc::channel(64);
    tokio::spawn(async move {
        let work = async {
            let limit = state.limits.scan_timeout;
            let scanned = tokio::time::timeout(limit, scan_github(&state, &target, &events, slot))
                .await
                .unwrap_or_else(|_| {
                    Err(ApiError::new(
                        StatusCode::GATEWAY_TIMEOUT,
                        "scan_timeout",
                        "the scan took too long and was stopped",
                    ))
                });
            match scanned {
                Ok(payload) => {
                    eprintln!(
                        "tenon-worker: scan {name} done: {} of {} files, {} findings, score {}, {} ms",
                        payload.report.files_scanned,
                        payload.total_repo_files,
                        payload.report.findings.len(),
                        payload.report.score,
                        payload.duration_ms,
                    );
                    // Only the default branch answers `GET /v1/scans`.
                    if target.git_ref.is_none() {
                        let public = state.github.is_public(&target).await;
                        // Public-only mode keeps nothing it cannot confirm.
                        // A full disk must not fail a scan that succeeded.
                        if (public || !state.github.is_public_only())
                            && let Err(error) = state.cache.put(&payload, public)
                        {
                            eprintln!("tenon-worker: scan {name} not cached: {error}");
                        }
                    }
                    match serde_json::to_value(&*payload) {
                        Ok(value) => event("result", &value),
                        Err(error) => event("error", &ApiError::internal(error).body()),
                    }
                }
                Err(error) => {
                    eprintln!("tenon-worker: scan {name} failed: {}", error.message);
                    event("error", &error.body())
                }
            }
        };
        tokio::select! {
            last = work => {
                let _ = events.send(last).await;
            }
            // Nobody is listening: stop spending API quota.
            () = events.closed() => eprintln!("tenon-worker: scan {name} cancelled by the client"),
        }
    });
    let stream = stream::unfold(receiver, |mut receiver| async move {
        receiver
            .recv()
            .await
            .map(|event| (Ok::<_, Infallible>(event), receiver))
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

pub(crate) async fn fixture(state: &AppState, name: &str) -> Result<Option<Payload>, ApiError> {
    let Some(files) = fixtures::files(name) else {
        return Ok(None);
    };
    let started = Instant::now();
    let total = files.len();
    let report = run_scanner(files, state.scan_slot().await?).await?;
    let scanned_at_ms = now_ms();
    Ok(Some(Payload {
        owner: fixtures::OWNER.into(),
        repo: name.into(),
        git_ref: None,
        source: "fixture",
        scanned_at_ms,
        scanned_at: rfc3339(scanned_at_ms),
        duration_ms: millis(started),
        total_repo_files: total,
        eligible_files: total,
        tree_truncated: false,
        report,
    }))
}

#[derive(Deserialize)]
pub(crate) struct Lookup {
    /// Answer `200 null` when there is no scan yet. A browser logs every 404 as
    /// an error, and "not scanned yet" is not one.
    #[serde(default)]
    optional: bool,
}

pub(crate) async fn lookup(
    State(state): State<Arc<AppState>>,
    Path((owner, repo)): Path<(String, String)>,
    Query(lookup): Query<Lookup>,
    headers: HeaderMap,
) -> Response {
    if owner == fixtures::OWNER {
        match fixture(&state, &repo).await {
            Ok(Some(payload)) => return json_response(StatusCode::OK, &payload),
            Ok(None) => {}
            Err(error) => return error.into_response(),
        }
    } else {
        match state.cache.get(&owner, &repo, state.is_operator(&headers)) {
            Ok(Some(payload)) => return raw_json(payload),
            Ok(None) => {}
            Err(error) => return ApiError::internal(error).into_response(),
        }
    }
    if lookup.optional {
        return json_response(StatusCode::OK, &Value::Null);
    }
    ApiError::new(
        StatusCode::NOT_FOUND,
        "scan_not_found",
        "no scan of this repository yet: POST /v1/scan/stream",
    )
    .into_response()
}
