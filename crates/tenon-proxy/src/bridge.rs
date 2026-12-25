//! The local live bridge: `GET /health`, `GET /ws`, `POST /decisions/{id}`,
//! `GET /history`, `POST /undo`, and `/relay/*` for the other proxies of the
//! same workspace.
//!
//! Only this machine can reach it. A web page can too, so `Host` is checked
//! against DNS rebinding and any `Origin` must be on the allowlist. Apart from
//! `/health` every route needs the secret the proxy holding the port wrote to
//! an owner-only file. Watchers and approvers present it as a bearer token (or
//! the `tenon-token.<secret>` WebSocket subprotocol). Relaying proxies never
//! send it: they sign each request with it and require a signed answer, so a
//! program squatting on the port learns nothing and can approve nothing.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path as FilePath, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tenon_protocol::canonical::sha256_hex;
use tenon_protocol::crypto::random_hex;
use tokio::sync::{broadcast, oneshot};

mod undo;
pub use undo::Compensation;

const H_AUTH: &str = "x-tenon-auth";
const H_PROOF: &str = "x-tenon-proof";
const SUBPROTOCOL: &str = "tenon";
const TOKEN_PROTOCOL: &str = "tenon-token.";
/// How often a relay checks on the hub and exchanges taint with it.
const WATCH: Duration = Duration::from_secs(1);
const ASK: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    ApproveOnce,
    KillSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldOutcome {
    Approved,
    Killed,
    TimedOut,
    /// There is nowhere to ask.
    NoApprover,
}

struct Pending {
    event: String,
    answer: oneshot::Sender<Action>,
}

#[derive(Default)]
struct Shared {
    holds: Mutex<HashMap<String, Pending>>,
    origins: Vec<String>,
    token_file: PathBuf,
    /// The secret this process serves with, while it holds the port.
    secret: RwLock<Option<String>>,
    /// Some proxy of this workspace has read what an outsider wrote. One-way.
    tainted: AtomicBool,
    undo: undo::UndoState,
}

#[derive(Clone)]
enum Kind {
    /// This process owns the port.
    Server(SocketAddr, Arc<tokio::sync::Notify>),
    /// Another `tenon proxy` owns it; send through that one.
    Relay(reqwest::Client, SocketAddr),
    Off,
}

pub struct Bridge {
    shared: Arc<Shared>,
    events: broadcast::Sender<String>,
    kind: RwLock<Kind>,
}

/// What a peer must compute to show it holds the secret.
fn mac(secret: &str, label: &str, nonce: &str, body: &[u8]) -> String {
    sha256_hex(format!("{secret}\n{label}\n{nonce}\n{}", sha256_hex(body)).as_bytes())
}

/// Compared through a hash, so that timing says nothing about the secret.
fn same(a: &str, b: &str) -> bool {
    sha256_hex(a.as_bytes()) == sha256_hex(b.as_bytes())
}

fn nonce() -> std::io::Result<String> {
    random_hex::<16>().map_err(std::io::Error::other)
}

/// Removes every permission but the current user's. `unsafe` is forbidden in
/// this workspace, so the system's own tool does it.
#[cfg(windows)]
fn owner_only(path: &FilePath) -> std::io::Result<()> {
    let failed = || std::io::Error::other("could not restrict the bridge token to its owner");
    let root = std::env::var_os("SystemRoot").ok_or_else(failed)?;
    let user = std::env::var("USERNAME").map_err(|_| failed())?;
    let user = match std::env::var("USERDOMAIN") {
        Ok(domain) => format!("{domain}\\{user}"),
        Err(_) => user,
    };
    let icacls = PathBuf::from(root).join("System32\\icacls.exe");
    let run = |args: &[&str]| -> std::io::Result<()> {
        // Silent: stdout is the MCP channel.
        let status = std::process::Command::new(&icacls)
            .arg(path)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        status.success().then_some(()).ok_or_else(failed)
    };
    // `/inheritance:r` keeps entries set on the file itself, so clear those first.
    run(&["/reset"])?;
    run(&["/inheritance:r", "/grant:r", &format!("{user}:F")])
}

#[cfg(not(windows))]
fn owner_only(_: &FilePath) -> std::io::Result<()> {
    // Set when the file is created.
    Ok(())
}

/// A fresh secret, in a new file only its owner can read.
fn write_secret(path: &FilePath) -> std::io::Result<String> {
    if let Some(parent) = path.parent() {
        tenon_protocol::state_dir::create_all(parent)?;
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    // Restricted before there is anything to read.
    owner_only(path)?;
    let secret = random_hex::<32>().map_err(std::io::Error::other)?;
    writeln!(file, "{secret}")?;
    Ok(secret)
}

/// The hub's secret, once it has shown that it holds it.
async fn prove(
    client: &reqwest::Client,
    address: SocketAddr,
    token_file: &FilePath,
) -> std::io::Result<String> {
    let nonce = nonce()?;
    let answer = client
        .get(format!("http://{address}/health?challenge={nonce}"))
        .timeout(ASK)
        .send()
        .await
        .map_err(std::io::Error::other)?
        .text()
        .await
        .map_err(std::io::Error::other)?;
    let secret = std::fs::read_to_string(token_file)?.trim().to_string();
    let answer: Value = serde_json::from_str(&answer)?;
    let proof = answer["proof"].as_str().unwrap_or_default();
    if secret.is_empty() || !same(proof, &mac(&secret, "health", &nonce, b"")) {
        return Err(std::io::Error::other(
            "whatever holds the bridge port does not know this workspace's secret",
        ));
    }
    Ok(secret)
}

/// Asks the proxy holding `address` to undo. Its secret is sent only once it
/// has shown it already holds it. Returns the HTTP status and the body, or
/// `None` if no proxy of this workspace is listening.
pub async fn request_undo(
    address: SocketAddr,
    token_file: &FilePath,
    body: &Value,
) -> std::io::Result<Option<(u16, String)>> {
    if !address.ip().is_loopback() {
        return Err(std::io::Error::other("the bridge is only on loopback"));
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .build()
        .map_err(std::io::Error::other)?;
    let Ok(secret) = prove(&client, address, token_file).await else {
        return Ok(None);
    };
    let response = client
        .post(format!("http://{address}/undo"))
        .bearer_auth(secret)
        .header(header::CONTENT_TYPE.as_str(), "application/json")
        .timeout(Duration::from_secs(600))
        .body(body.to_string())
        .send()
        .await
        .map_err(std::io::Error::other)?;
    let status = response.status().as_u16();
    let text = response.text().await.map_err(std::io::Error::other)?;
    Ok(Some((status, text)))
}

enum RelayError {
    TimedOut,
    /// Gone, or not the hub.
    Unreachable,
    Refused,
}

impl Bridge {
    /// No listener: every `HOLD` is refused.
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self {
            shared: Arc::default(),
            events: broadcast::channel(16).0,
            kind: RwLock::new(Kind::Off),
        })
    }

    /// Binds `address`, or relays to the proxy of this workspace already
    /// listening there. `token_file` holds the secret the two share.
    pub async fn start(
        address: SocketAddr,
        origins: Vec<String>,
        token_file: &FilePath,
    ) -> std::io::Result<Arc<Self>> {
        if !address.ip().is_loopback() {
            return Err(std::io::Error::other(
                "the bridge only binds loopback addresses",
            ));
        }
        let bridge = Arc::new(Self {
            shared: Arc::new(Shared {
                origins,
                token_file: token_file.to_path_buf(),
                ..Shared::default()
            }),
            events: broadcast::channel(1024).0,
            kind: RwLock::new(Kind::Off),
        });
        match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => bridge.serve(listener)?,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .connect_timeout(Duration::from_secs(2))
                    .build()
                    .map_err(std::io::Error::other)?;
                prove(&client, address, token_file).await?;
                bridge.set_kind(Kind::Relay(client, address));
                tokio::spawn(watch(Arc::downgrade(&bridge)));
            }
            Err(error) => return Err(error),
        }
        Ok(bridge)
    }

    /// Becomes the hub. The secret is on disk before the first request is read.
    fn serve(self: &Arc<Self>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        let address = listener.local_addr()?;
        let secret = write_secret(&self.shared.token_file)?;
        *self
            .shared
            .secret
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(secret);
        let stop = Arc::new(tokio::sync::Notify::new());
        self.set_kind(Kind::Server(address, Arc::clone(&stop)));
        let app = router(Arc::clone(self));
        tokio::spawn(async move {
            let stopped = async move { stop.notified().await };
            if let Err(error) = axum::serve(listener, app)
                .with_graceful_shutdown(stopped)
                .await
            {
                eprintln!("tenon: bridge stopped: {error}");
            }
        });
        Ok(())
    }

    fn kind(&self) -> Kind {
        self.kind
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_kind(&self, kind: Kind) {
        *self.kind.write().unwrap_or_else(PoisonError::into_inner) = kind;
    }

    fn secret(&self) -> Option<String> {
        self.shared
            .secret
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Stops listening; a relay of the same workspace takes the port over.
    pub fn close(&self) {
        if let Kind::Server(_, stop) = self.kind() {
            self.set_kind(Kind::Off);
            stop.notify_one();
        }
    }

    /// Takes over a port whose owner has gone. False if someone else has it.
    async fn promote(self: &Arc<Self>) -> bool {
        match self.kind() {
            Kind::Server(..) => true,
            Kind::Off => false,
            Kind::Relay(_, address) => match tokio::net::TcpListener::bind(address).await {
                Ok(listener) => match self.serve(listener) {
                    Ok(()) => true,
                    Err(error) => {
                        eprintln!("tenon: could not take over the bridge: {error}");
                        false
                    }
                },
                Err(_) => matches!(self.kind(), Kind::Server(..)),
            },
        }
    }

    pub fn address(&self) -> Option<SocketAddr> {
        match self.kind() {
            Kind::Server(address, _) => Some(address),
            _ => None,
        }
    }

    /// A signed request to the hub, and its signed answer.
    async fn ask(
        &self,
        client: &reqwest::Client,
        address: SocketAddr,
        path: &str,
        body: &Value,
        timeout: Duration,
    ) -> Result<String, RelayError> {
        // Proven first: the body itself must not reach a squatter.
        let secret = prove(client, address, &self.shared.token_file)
            .await
            .map_err(|_| RelayError::Unreachable)?;
        let nonce = nonce().map_err(|_| RelayError::Unreachable)?;
        let body = body.to_string();
        let failed = |e: reqwest::Error| {
            if e.is_timeout() {
                RelayError::TimedOut
            } else {
                RelayError::Unreachable
            }
        };
        let response = client
            .post(format!("http://{address}{path}"))
            .header(header::CONTENT_TYPE.as_str(), "application/json")
            .header(
                H_AUTH,
                format!("{nonce}:{}", mac(&secret, path, &nonce, body.as_bytes())),
            )
            .timeout(timeout)
            .body(body)
            .send()
            .await
            .map_err(failed)?;
        if !response.status().is_success() {
            return Err(RelayError::Refused);
        }
        let proof = response
            .headers()
            .get(H_PROOF)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .unwrap_or_default();
        let text = response.text().await.map_err(failed)?;
        if !same(&proof, &mac(&secret, "reply", &nonce, text.as_bytes())) {
            return Err(RelayError::Unreachable);
        }
        Ok(text)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.events.subscribe()
    }

    pub fn emit(self: &Arc<Self>, event: Value) {
        let _ = self.events.send(event.to_string());
        if let Kind::Relay(client, address) = self.kind() {
            let bridge = Arc::clone(self);
            tokio::spawn(async move {
                let _ = bridge
                    .ask(&client, address, "/relay/events", &event, ASK)
                    .await;
            });
        }
    }

    /// Records that this workspace has read outside input. Returns once the
    /// hub knows, so a sibling asked afterwards is already restrained.
    pub async fn taint_workspace(self: &Arc<Self>) {
        self.shared.tainted.store(true, Ordering::SeqCst);
        if let Kind::Relay(client, address) = self.kind() {
            let told = self
                .ask(&client, address, "/relay/taint", &Value::Null, ASK)
                .await;
            if told.is_err() {
                self.promote().await;
            }
        }
    }

    /// Whether any proxy of this workspace has. A relay asks the hub.
    pub async fn workspace_tainted(self: &Arc<Self>) -> bool {
        if !self.shared.tainted.load(Ordering::SeqCst)
            && let Kind::Relay(client, address) = self.kind()
        {
            self.learn(&client, address).await;
        }
        self.shared.tainted.load(Ordering::SeqCst)
    }

    /// Merges the hub's taint into ours, and takes up any inverse calls it has
    /// for our server. False if the hub did not answer.
    async fn learn(self: &Arc<Self>, client: &reqwest::Client, address: SocketAddr) -> bool {
        let Ok(text) = self
            .ask(
                client,
                address,
                "/relay/state",
                &self.shared.undo.heartbeat(),
                ASK,
            )
            .await
        else {
            return false;
        };
        let state: Value = serde_json::from_str(&text).unwrap_or_default();
        self.run_handed(&state, client, address);
        if state["workspace_tainted"] == true {
            self.shared.tainted.store(true, Ordering::SeqCst);
        } else if self.shared.tainted.load(Ordering::SeqCst) {
            // A new hub that has not heard yet.
            let _ = self
                .ask(client, address, "/relay/taint", &Value::Null, ASK)
                .await;
        }
        true
    }

    /// Ids of the calls waiting for a person.
    pub fn pending(&self) -> Vec<String> {
        self.holds().keys().cloned().collect()
    }

    fn holds(&self) -> std::sync::MutexGuard<'_, HashMap<String, Pending>> {
        self.shared
            .holds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Answers a waiting call. False if there is none by that id.
    pub fn decide(&self, request_id: &str, action: Action) -> bool {
        match self.holds().remove(request_id) {
            Some(pending) => pending.answer.send(action).is_ok(),
            None => false,
        }
    }

    /// Publishes `event` and waits for the answer. `event.request_id` must be
    /// unguessable.
    pub async fn hold(
        self: &Arc<Self>,
        request_id: &str,
        event: Value,
        timeout: Duration,
    ) -> HoldOutcome {
        match self.kind() {
            Kind::Off => HoldOutcome::NoApprover,
            Kind::Relay(client, address) => {
                match self
                    .ask(&client, address, "/relay/holds", &event, timeout)
                    .await
                {
                    Ok(text) => match serde_json::from_str::<Decision>(&text) {
                        Ok(decision) => match decision.action {
                            Action::ApproveOnce => HoldOutcome::Approved,
                            Action::KillSession => HoldOutcome::Killed,
                        },
                        Err(_) => HoldOutcome::NoApprover,
                    },
                    Err(RelayError::TimedOut) => HoldOutcome::TimedOut,
                    // The hub has gone: ask here instead, if the port is ours.
                    Err(RelayError::Unreachable) if self.promote().await => {
                        self.ask_locally(request_id, event, timeout).await
                    }
                    Err(_) => HoldOutcome::NoApprover,
                }
            }
            Kind::Server(..) => self.ask_locally(request_id, event, timeout).await,
        }
    }

    async fn ask_locally(&self, request_id: &str, event: Value, timeout: Duration) -> HoldOutcome {
        let Some(address) = self.address() else {
            return HoldOutcome::NoApprover;
        };
        eprintln!(
            "tenon: HOLD {request_id}. Approve in the dashboard, or POST {{\"action\":\"approve_once\"}} (or \"kill_session\") to http://{address}/decisions/{request_id} with `Authorization: Bearer` and the contents of {}",
            self.shared.token_file.display()
        );
        let (answer, waiting) = oneshot::channel();
        let text = event.to_string();
        self.holds().insert(
            request_id.to_string(),
            Pending {
                event: text.clone(),
                answer,
            },
        );
        let _ = self.events.send(text);
        // Dropped on every way out, including a relaying proxy hanging up.
        let mut open = OpenHold {
            bridge: self,
            id: request_id,
            outcome: "abandoned",
        };
        let result = tokio::time::timeout(timeout, waiting).await;
        let (answer, word) = match result {
            Ok(Ok(Action::ApproveOnce)) => (HoldOutcome::Approved, "approved"),
            Ok(Ok(Action::KillSession)) => (HoldOutcome::Killed, "killed"),
            _ => (HoldOutcome::TimedOut, "timed_out"),
        };
        open.outcome = word;
        answer
    }
}

/// A relay's heartbeat: it shares taint, and takes the port when the hub goes.
async fn watch(bridge: Weak<Bridge>) {
    loop {
        tokio::time::sleep(WATCH).await;
        let Some(bridge) = bridge.upgrade() else {
            return;
        };
        let Kind::Relay(client, address) = bridge.kind() else {
            return;
        };
        if !bridge.learn(&client, address).await && bridge.promote().await {
            eprintln!("tenon: the bridge on {address} is now served by this proxy");
            return;
        }
    }
}

/// A question on screen. Dropping it takes it down for every watcher.
struct OpenHold<'a> {
    bridge: &'a Bridge,
    id: &'a str,
    outcome: &'static str,
}

impl Drop for OpenHold<'_> {
    fn drop(&mut self) {
        self.bridge.holds().remove(self.id);
        let event =
            json!({"type": "hold_resolved", "request_id": self.id, "outcome": self.outcome});
        let _ = self.bridge.events.send(event.to_string());
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Decision {
    action: Action,
}

/// The bearer secret, from the header or from the WebSocket subprotocols (the
/// only place a browser can put it on an upgrade).
fn presented(headers: &HeaderMap) -> Option<&str> {
    let text = |name| {
        headers
            .get(name)
            .and_then(|v: &header::HeaderValue| v.to_str().ok())
    };
    text(header::AUTHORIZATION)
        .and_then(|v| v.strip_prefix("Bearer "))
        .or_else(|| {
            text(header::SEC_WEBSOCKET_PROTOCOL)?
                .split(',')
                .find_map(|p| p.trim().strip_prefix(TOKEN_PROTOCOL))
        })
}

async fn guard(State(bridge): State<Arc<Bridge>>, request: Request, next: Next) -> Response {
    let port = bridge.address().map_or(0, |a| a.port());
    // Read everything now: a borrowed request cannot be held across an await.
    let header_text = |name: header::HeaderName, request: &Request| {
        let value = request.headers().get(name);
        value.and_then(|v| v.to_str().ok()).map(str::to_string)
    };
    let host = header_text(header::HOST, &request);
    let origin = header_text(header::ORIGIN, &request);
    let host_ok = host.is_some_and(|h| {
        [
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ]
        .contains(&h)
    });
    let path = request.uri().path();
    let relay = path.starts_with("/relay/");
    // `/relay/*` is verified against the request body, by its handlers.
    let needs_bearer =
        matches!(path, "/ws" | "/undo" | "/history") || path.starts_with("/decisions/");
    let origin_ok = origin
        .as_ref()
        .is_none_or(|o| !relay && bridge.shared.origins.contains(o));
    if !host_ok || !origin_ok {
        return StatusCode::FORBIDDEN.into_response();
    }
    let preflight = request.method() == Method::OPTIONS;
    // Settled before the await below: a borrowed request cannot cross it.
    let authorised = matches!(
        (bridge.secret(), presented(request.headers())),
        (Some(secret), Some(given)) if same(&secret, given)
    );
    if needs_bearer && !preflight && !authorised {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut response = if preflight {
        (
            StatusCode::NO_CONTENT,
            [
                (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST"),
                (
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "authorization, content-type",
                ),
            ],
        )
            .into_response()
    } else {
        next.run(request).await
    };
    if let Some(origin) = origin
        && let Ok(value) = origin.parse()
    {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    response
}

fn router(bridge: Arc<Bridge>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ws", get(upgrade))
        .route("/decisions/{request_id}", post(decide))
        .route("/relay/events", post(relay_event))
        .route("/relay/holds", post(relay_hold))
        .route("/relay/taint", post(relay_taint))
        .route("/relay/state", post(undo::relay_state))
        .route("/relay/compensated", post(undo::relay_compensated))
        .route("/undo", post(undo::undo))
        .route("/history", get(undo::history))
        .layer(middleware::from_fn_with_state(Arc::clone(&bridge), guard))
        .with_state(bridge)
}

#[derive(Deserialize)]
struct Challenge {
    challenge: Option<String>,
}

async fn health(State(bridge): State<Arc<Bridge>>, Query(query): Query<Challenge>) -> Json<Value> {
    let mut answer =
        json!({"status": "ok", "service": "tenon-proxy", "pending_holds": bridge.pending().len()});
    if let (Some(nonce), Some(secret)) = (query.challenge, bridge.secret()) {
        answer["proof"] = json!(mac(&secret, "health", &nonce, b""));
    }
    Json(answer)
}

async fn decide(
    State(bridge): State<Arc<Bridge>>,
    Path(request_id): Path<String>,
    Json(decision): Json<Decision>,
) -> StatusCode {
    if bridge.decide(&request_id, decision.action) {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

/// Checks a relay's signature. Returns the secret and nonce to answer with.
fn verified(
    bridge: &Bridge,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(String, String), StatusCode> {
    let secret = bridge.secret().ok_or(StatusCode::UNAUTHORIZED)?;
    let (nonce, given) = headers
        .get(H_AUTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(':'))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !same(given, &mac(&secret, uri.path(), nonce, body)) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok((secret, nonce.to_string()))
}

fn signed((secret, nonce): (String, String), body: String) -> Response {
    let proof = mac(&secret, "reply", &nonce, body.as_bytes());
    ([(H_PROOF, proof)], body).into_response()
}

async fn relay_event(
    State(bridge): State<Arc<Bridge>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match verified(&bridge, &uri, &headers, &body) {
        Ok(key) => {
            if let Ok(event) = serde_json::from_slice::<Value>(&body) {
                let _ = bridge.events.send(event.to_string());
            }
            signed(key, String::new())
        }
        Err(status) => status.into_response(),
    }
}

async fn relay_taint(
    State(bridge): State<Arc<Bridge>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match verified(&bridge, &uri, &headers, &body) {
        Ok(key) => {
            bridge.shared.tainted.store(true, Ordering::SeqCst);
            signed(key, String::new())
        }
        Err(status) => status.into_response(),
    }
}

async fn relay_hold(
    State(bridge): State<Arc<Bridge>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let key = match verified(&bridge, &uri, &headers, &body) {
        Ok(key) => key,
        Err(status) => return status.into_response(),
    };
    let Ok(event) = serde_json::from_slice::<BTreeMap<String, Value>>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(id) = event
        .get("request_id")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let event = json!(event);
    let action = match bridge.hold(&id, event, Duration::from_secs(3600)).await {
        HoldOutcome::Approved => Action::ApproveOnce,
        HoldOutcome::Killed => Action::KillSession,
        _ => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    signed(key, json!(Decision { action }).to_string())
}

async fn upgrade(State(bridge): State<Arc<Bridge>>, socket: WebSocketUpgrade) -> Response {
    socket
        .protocols([SUBPROTOCOL])
        .on_upgrade(move |socket| stream(bridge, socket))
}

async fn stream(bridge: Arc<Bridge>, mut socket: WebSocket) {
    let mut events = bridge.subscribe();
    let waiting: Vec<String> = bridge.holds().values().map(|p| p.event.clone()).collect();
    for event in waiting {
        if socket.send(Message::Text(event.into())).await.is_err() {
            return;
        }
    }
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(event) => {
                    if socket.send(Message::Text(event.into())).await.is_err() {
                        return;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => return,
            },
            incoming = socket.recv() => {
                if !matches!(incoming, Some(Ok(_))) {
                    return;
                }
            }
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::owner_only;

    // `/inheritance:r` alone leaves an entry that is set on the file itself.
    #[test]
    fn an_entry_set_on_the_file_itself_is_removed_too() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bridge.token");
        std::fs::write(&file, "").unwrap();
        let icacls = |args: &[&str]| {
            let out = std::process::Command::new("icacls")
                .arg(&file)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        // The Administrators group, by number so that any Windows language works.
        icacls(&["/grant", "*S-1-5-32-544:F"]);

        owner_only(&file).unwrap();

        let acl = icacls(&[]);
        assert_eq!(acl.matches(":(").count(), 1, "{acl}");
    }
}
