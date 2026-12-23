//! Router, shared state, the loopback guard and the one error shape.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use tenon_protocol::receipt::ReceiptLog;
use tenon_proxy::keys;
use tokio::sync::OnceCell;

use crate::cache::Cache;
use crate::github::{GitHub, GitHubError};
use crate::ingest::IngestToken;
use crate::{analyze, attest, directory, ingest, scan, simulate};

/// Where the web app runs in development.
pub const DEFAULT_ORIGINS: [&str; 2] = ["http://127.0.0.1:3000", "http://localhost:3000"];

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
    /// Ingested and simulated receipts are separate chains, each with its own
    /// single writer.
    pub(crate) ingest_log: ReceiptLog,
    pub(crate) simulate_log: ReceiptLog,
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
        let open = |name: &str| {
            let keypair = keys::load_or_create(&key_path)?;
            let public = (keypair.public_key().to_hex(), keypair.kid().to_string());
            let log = ReceiptLog::open(&settings.data_dir.join(name), keypair)
                .map_err(|e| format!("{name}: {e}"))?;
            Ok::<_, String>((log, public))
        };
        let (ingest_log, _) = open("ingest.db")?;
        let (simulate_log, (public_key, kid)) = open("simulate.db")?;
        Ok(Arc::new(Self {
            github: settings.github,
            cache: Cache::open(&settings.cache_path)?,
            fixtures: OnceCell::new(),
            data_dir: settings.data_dir,
            ingest_tokens,
            origins: settings.origins,
            allowed_hosts: settings.allowed_hosts,
            ingest_log,
            simulate_log,
            public_key,
            kid,
        }))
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
        eprintln!("tenon-worker: internal error: {error}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            error.to_string(),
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
        Self {
            status: StatusCode::from_u16(error.status()).unwrap_or(StatusCode::BAD_GATEWAY),
            code: error.code(),
            message: error.to_string(),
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
