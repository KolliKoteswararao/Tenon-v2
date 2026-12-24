//! `tenon-worker`, the HTTP and SSE API, on 127.0.0.1:8788 unless
//! `TENON_WORKER_ADDR` says otherwise.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use tenon_worker::github::GitHub;
use tenon_worker::{AppState, DEFAULT_ORIGINS, Limits, Settings, TrustProxy, app, check_exposure};

const DEFAULT_ADDRESS: &str = "127.0.0.1:8788";

fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn list(name: &str) -> Option<Vec<String>> {
    variable(name).map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
}

async fn run() -> Result<(), String> {
    let address: SocketAddr = variable("TENON_WORKER_ADDR")
        .unwrap_or_else(|| DEFAULT_ADDRESS.into())
        .parse()
        .map_err(|_| "TENON_WORKER_ADDR must be an IP and port, for example 0.0.0.0:8788")?;
    let token = variable("GITHUB_TOKEN");
    if token.is_none() {
        eprintln!(
            "tenon-worker: GITHUB_TOKEN is not set: GitHub allows 60 API requests an hour and private repositories cannot be scanned"
        );
    }
    let operator_token = variable("TENON_OPERATOR_TOKEN");
    let trust_proxy = TrustProxy::parse(variable("TENON_TRUST_PROXY").as_deref())?;
    // Exactly `true`: a typo must leave the guard below in place.
    let public_only = variable("TENON_GITHUB_PUBLIC_ONLY").as_deref() == Some("true");
    let github = GitHub::new(token)
        .map_err(|e| e.to_string())?
        .public_only(public_only);
    // The guard is for a token that could show a caller private code. A
    // public-only worker refuses private repositories itself.
    check_exposure(
        address,
        github.has_token() && !github.is_public_only(),
        operator_token.is_some(),
        trust_proxy,
    )?;
    if github.has_token() && github.is_public_only() {
        eprintln!(
            "tenon-worker: TENON_GITHUB_PUBLIC_ONLY is on: private repositories are refused, and any caller may spend the GITHUB_TOKEN quota"
        );
    }
    let ingest_tokens = list("TENON_INGEST_TOKEN_SHA256").unwrap_or_default();
    if ingest_tokens.is_empty() {
        eprintln!("tenon-worker: TENON_INGEST_TOKEN_SHA256 is not set: /v1/ingest is off");
    }
    let state = AppState::new(Settings {
        github,
        data_dir: variable("TENON_WORKER_DATA_DIR")
            .map_or_else(|| PathBuf::from(".tenon/worker"), PathBuf::from),
        cache_path: variable("TENON_WORKER_DB")
            .map_or_else(|| PathBuf::from(".tenon/worker-cache.db"), PathBuf::from),
        ingest_tokens,
        origins: list("TENON_WORKER_ORIGINS")
            .unwrap_or_else(|| DEFAULT_ORIGINS.map(String::from).to_vec()),
        allowed_hosts: list("TENON_WORKER_ALLOWED_HOSTS").unwrap_or_default(),
        operator_token,
        public_bind: !address.ip().is_loopback(),
        trust_proxy,
        limits: Limits::default(),
    })?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|e| format!("{address}: {e}"))?;
    eprintln!("tenon-worker: listening on http://{address}");
    // The peer address is what the rate limit is counted against.
    let service = app(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .await
        .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tenon-worker: {error}");
            ExitCode::FAILURE
        }
    }
}
