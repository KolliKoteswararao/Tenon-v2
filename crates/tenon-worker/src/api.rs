//! Router, shared state, the loopback guard and the one error shape.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use tenon_protocol::canonical::sha256_hex;
use tenon_protocol::crypto::Keypair;
use tenon_protocol::receipt::ReceiptLog;
use tenon_proxy::keys;
use tokio::sync::{OnceCell, OwnedSemaphorePermit, Semaphore};

use crate::cache::Cache;
use crate::github::{GitHub, GitHubError};
use crate::ingest::IngestToken;
use crate::limit::{Limits, RateLimiter, TrustProxy};
use crate::{analyze, attest, directory, ingest, scan, simulate};

/// Where the web app runs in development.
pub const DEFAULT_ORIGINS: [&str; 2] = ["http://127.0.0.1:4311", "http://localhost:4311"];

pub struct Settings {
    pub github: GitHub,
    /// Holds the worker key and the two receipt databases.
    pub data_dir: PathBuf,
    /// SQLite file holding completed scans across restarts.
    pub cache_path: PathBuf,
    /// `org:sha256hex` entries, or bare hashes. Empty turns ingest off.
    pub ingest_tokens: Vec<String>,
    /// Web origins allowed to call the worker from a browser.
    pub origins: Vec<String>,
    /// `Host` names served besides loopback ones, for a deployed worker.
    pub allowed_hosts: Vec<String>,
    /// Lets the caller read private results and, on a public worker, scan.
    pub operator_token: Option<String>,
    /// The worker listens beyond this machine.
    pub public_bind: bool,
    /// The proxy whose word is taken for the caller's address.
    pub trust_proxy: TrustProxy,
    pub limits: Limits,
}

/// A worker reachable from the network must not lend its GitHub token to
/// whoever connects.
pub fn check_exposure(
    address: SocketAddr,
    has_github_token: bool,
    has_operator_token: bool,
    trust_proxy: TrustProxy,
) -> Result<(), String> {
    let reachable = !address.ip().is_loopback() || trust_proxy != TrustProxy::Off;
    if reachable && has_github_token && !has_operator_token {
        return Err(format!(
            "refusing to listen on {address} with GITHUB_TOKEN set and no TENON_OPERATOR_TOKEN: \
             anyone who can reach it, directly or through a proxy, could scan whatever that \
             token can read"
        ));
    }
    Ok(())
}

pub struct AppState {
    pub(crate) github: GitHub,
    pub(crate) cache: Cache,
    /// The built-in samples' directory rows, scanned once on first use.
    pub(crate) fixtures: OnceCell<Vec<Value>>,
    pub(crate) data_dir: PathBuf,
    pub(crate) ingest_tokens: Vec<IngestToken>,
    origins: Vec<String>,
    allowed_hosts: Vec<String>,
    /// SHA-256 of the operator token.
    operator: Option<String>,
    public_bind: bool,
    trust_proxy: TrustProxy,
    pub(crate) limits: Limits,
    scans: Arc<Semaphore>,
    rates: RateLimiter,
    /// Ingested receipts are one chain with a single writer. Simulated ones
    /// are signed with the same key and never stored.
    pub(crate) ingest_log: ReceiptLog,
    pub(crate) keypair: Keypair,
    pub(crate) public_key: String,
    pub(crate) kid: String,
}

impl AppState {
    pub fn new(settings: Settings) -> Result<Arc<Self>, String> {
        let ingest_tokens = settings
            .ingest_tokens
            .iter()
            .map(|entry| IngestToken::parse(entry))
            .collect::<Result<_, _>>()?;
        std::fs::create_dir_all(&settings.data_dir)
            .map_err(|e| format!("{}: {e}", settings.data_dir.display()))?;
        let key_path = settings.data_dir.join("worker.key");
        let keypair = keys::load_or_create(&key_path)?;
        let public_key = keypair.public_key().to_hex();
        let kid = keypair.kid().to_string();
        let ingest_log = ReceiptLog::open(
            &settings.data_dir.join("ingest.db"),
            keys::load_or_create(&key_path)?,
        )
        .map_err(|e| format!("ingest.db: {e}"))?;
        let operator = settings
            .operator_token
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty())
            .map(|token| sha256_hex(token.as_bytes()));
        Ok(Arc::new(Self {
            github: settings.github,
            cache: Cache::open(&settings.cache_path)?,
            fixtures: OnceCell::new(),
            data_dir: settings.data_dir,
            ingest_tokens,
            origins: settings.origins,
            allowed_hosts: settings.allowed_hosts,
            operator,
            // A proxy that is trusted brings the network to a loopback bind.
            public_bind: settings.public_bind || settings.trust_proxy != TrustProxy::Off,
            trust_proxy: settings.trust_proxy,
            scans: Arc::new(Semaphore::new(settings.limits.concurrent_scans)),
            rates: RateLimiter::new(settings.limits.requests_per_minute),
            limits: settings.limits,
            ingest_log,
            keypair,
            public_key,
            kid,
        }))
    }
}

/// Equality that takes the same time wherever the two differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && std::hint::black_box(
            a.bytes()
                .zip(b.bytes())
                .fold(0u8, |acc, (x, y)| acc | (x ^ y)),
        ) == 0
}

impl AppState {
    /// Whether the request carries the operator token. Only hashes are
    /// compared, so neither content nor length of the token leaks by timing.
    pub(crate) fn is_operator(&self, headers: &HeaderMap) -> bool {
        let presented = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|token| sha256_hex(token.trim().as_bytes()));
        match (&self.operator, presented) {
            (Some(known), Some(presented)) => same(known, &presented),
            _ => false,
        }
    }

    /// On a public worker holding a GitHub token, only the operator may spend
    /// it, unless the worker reads public repositories only.
    pub(crate) fn may_scan(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        if self.public_bind
            && self.github.has_token()
            && !self.github.is_public_only()
            && !self.is_operator(headers)
        {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "operator_required",
                "send `Authorization: Bearer <TENON_OPERATOR_TOKEN>` to scan on this worker",
            ));
        }
        Ok(())
    }

    /// A place among the scans allowed to run at once.
    pub(crate) async fn scan_slot(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        let waiting = Arc::clone(&self.scans).acquire_owned();
        match tokio::time::timeout(self.limits.queue_wait, waiting).await {
            Ok(Ok(permit)) => Ok(permit),
            _ => Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "scan_busy",
                "too many scans are running: try again shortly",
            )),
        }
    }
}

/// Every failure leaves as `{"error": {"code", "message"}}`.
#[derive(Debug)]
pub(crate) struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub reset_epoch_s: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            reset_epoch_s: None,
        }
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn internal(error: impl std::fmt::Display) -> Self {
        // The detail is for the operator: it can name files and hosts.
        eprintln!("tenon-worker: internal error: {error}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error: see the worker log",
        )
    }

    pub fn body(&self) -> Value {
        json!({
            "status": self.status.as_u16(),
            "code": self.code,
            "message": self.message,
            "reset_epoch_s": self.reset_epoch_s,
        })
    }
}

impl From<GitHubError> for ApiError {
    fn from(error: GitHubError) -> Self {
        let message = match &error {
            GitHubError::Network(detail) => {
                eprintln!("tenon-worker: GitHub unreachable: {detail}");
                "could not reach GitHub: see the worker log".to_string()
            }
            _ => error.to_string(),
        };
        Self {
            status: StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_GATEWAY),
            code: error.code(),
            message,
            reset_epoch_s: error.reset_epoch_s(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        json_response(self.status, &json!({"error": self.body()}))
    }
}

pub(crate) fn json_response(status: StatusCode, value: &impl serde::Serialize) -> Response {
    match serde_json::to_string(value) {
        Ok(body) => (status, [(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(error) => ApiError::internal(error).into_response(),
    }
}

/// A body that is already JSON.
pub(crate) fn raw_json(body: String) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

/// The `Host` header without its port.
fn host_name(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

fn is_allowed_host(host: &str, extra: &[String]) -> bool {
    let name = host_name(host);
    matches!(name, "127.0.0.1" | "localhost" | "[::1]")
        || extra.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// The worker may hold a GitHub token, so a web page must not be able to drive
/// it: the `Host` check defeats DNS rebinding, the `Origin` check other sites.
async fn guard(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let text = |headers: &HeaderMap, name| {
        headers
            .get(name)
            .and_then(|v: &HeaderValue| v.to_str().ok())
            .map(str::to_string)
    };
    let host = text(request.headers(), header::HOST);
    if !host.is_some_and(|h| is_allowed_host(&h, &state.allowed_hosts)) {
        return ApiError::new(StatusCode::FORBIDDEN, "forbidden_host", "unexpected Host")
            .into_response();
    }
    let origin = request.headers().get(header::ORIGIN).cloned();
    if let Some(origin) = &origin
        && !state.origins.iter().any(|o| origin == o.as_str())
    {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden_origin",
            "this origin may not call the worker",
        )
        .into_response();
    }
    let mut response = if request.method() == Method::OPTIONS {
        let mut preflight = StatusCode::NO_CONTENT.into_response();
        let headers = preflight.headers_mut();
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("content-type, authorization"),
        );
        preflight
    } else if request.method() == Method::POST
        && !state.rates.allow(
            state.trust_proxy.client_ip(
                request
                    .extensions()
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|peer| peer.0.ip()),
                request.headers(),
            ),
        )
    {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests: try again in a minute",
        )
        .into_response()
    } else {
        next.run(request).await
    };
    if let Some(origin) = origin {
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(header::VARY, HeaderValue::from_static("origin"));
    }
    response
}

async fn health(State(state): State<Arc<AppState>>) -> Response {
    json_response(
        StatusCode::OK,
        &json!({
            "status": "ok",
            "service": "tenon-worker",
            "version": env!("CARGO_PKG_VERSION"),
            "github_token": state.github.has_token(),
            "public_only": state.github.is_public_only(),
            "ingest_enabled": !state.ingest_tokens.is_empty(),
        }),
    )
}

pub fn app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/scan/stream", post(scan::stream))
        .route("/v1/scans", get(directory::list))
        .route("/v1/scans/{owner}/{repo}", get(scan::lookup))
        .route("/v1/attest/demo", get(attest::demo))
        .route("/v1/analyze/config", post(analyze::config))
        .route("/v1/simulate", post(simulate::simulate))
        .route("/v1/ingest", post(ingest::ingest))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), guard))
        .with_state(state)
}
