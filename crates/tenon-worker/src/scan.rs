//! `POST /v1/scan/stream` and `GET /v1/scans/{owner}/{repo}`.

use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_protocol::now_ms;
use tenon_scanner::{ScanError, ScanReport, SourceFile, scan_files, secrets};
use tokio::sync::mpsc;

use crate::api::{ApiError, AppState, json_response};
use crate::fixtures;
use crate::github::{MAX_FILES, Progress};
use crate::repo::{RepoRef, parse_github_repo};

const CACHE_ENTRIES: usize = 100;

/// The unified result: provenance, coverage, then the scanner's report.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Payload {
    owner: String,
    repo: String,
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    source: &'static str,
    scanned_at_ms: u64,
    duration_ms: u64,
    total_repo_files: usize,
    eligible_files: usize,
    partial: bool,
    tree_truncated: bool,
    #[serde(flatten)]
    report: ScanReport,
}

/// Recent scans of default branches, oldest first.
#[derive(Default)]
pub(crate) struct Cache(Mutex<Vec<(String, Arc<Payload>)>>);

impl Cache {
    fn key(owner: &str, repo: &str) -> String {
        format!("{owner}/{repo}").to_ascii_lowercase()
    }

    fn get(&self, owner: &str, repo: &str) -> Option<Arc<Payload>> {
        let key = Self::key(owner, repo);
        let entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entries
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, payload)| Arc::clone(payload))
    }

    fn put(&self, payload: Arc<Payload>) {
        let key = Self::key(&payload.owner, &payload.repo);
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|(k, _)| *k != key);
        if entries.len() >= CACHE_ENTRIES {
            entries.remove(0);
        }
        entries.push((key, payload));
    }
}

async fn run_scanner(files: Vec<SourceFile>) -> Result<ScanReport, ApiError> {
    // Scanning is CPU work and must not stall the other requests.
    tokio::task::spawn_blocking(move || scan_files(&files))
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
    let mut report = run_scanner(snapshot.files).await?;
    eprintln!(
        "tenon-worker: scan {}/{} timing: fetch_ms={fetch_ms} scan_ms={}",
        target.owner,
        target.repo,
        millis(scanning),
    );
    report.files_skipped_non_production = snapshot.non_production_files;
    for path in snapshot.oversized {
        report
            .warnings
            .push(format!("{path}: larger than 1 MB, not scanned"));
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
    Ok(Arc::new(Payload {
        owner: target.owner.clone(),
        repo: target.repo.clone(),
        git_ref: target.git_ref.clone(),
        source: "github",
        scanned_at_ms: now_ms(),
        duration_ms: millis(started),
        total_repo_files: snapshot.total_repo_files,
        eligible_files: snapshot.eligible_files,
        partial: snapshot.tree_truncated || snapshot.eligible_files > MAX_FILES,
        tree_truncated: snapshot.tree_truncated,
        report,
    }))
}

#[derive(Deserialize)]
struct ScanRequest {
    repo: String,
}

pub(crate) async fn stream(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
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

    let (events, receiver) = mpsc::channel(64);
    tokio::spawn(async move {
        let work = async {
            match scan_github(&state, &target, &events).await {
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
                        state.cache.put(Arc::clone(&payload));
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

async fn fixture(name: &str) -> Result<Option<Payload>, ApiError> {
    let Some(files) = fixtures::files(name) else {
        return Ok(None);
    };
    let started = Instant::now();
    let total = files.len();
    let report = run_scanner(files).await?;
    Ok(Some(Payload {
        owner: fixtures::OWNER.into(),
        repo: name.into(),
        git_ref: None,
        source: "fixture",
        scanned_at_ms: now_ms(),
        duration_ms: millis(started),
        total_repo_files: total,
        eligible_files: total,
        partial: false,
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
) -> Response {
    if owner == fixtures::OWNER {
        match fixture(&repo).await {
            Ok(Some(payload)) => return json_response(StatusCode::OK, &payload),
            Ok(None) => {}
            Err(error) => return error.into_response(),
        }
    } else if let Some(payload) = state.cache.get(&owner, &repo) {
        return json_response(StatusCode::OK, &*payload);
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
