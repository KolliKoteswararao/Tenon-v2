#![allow(dead_code, reason = "each test file uses a different part")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde_json::{Value, json};
use tenon_protocol::crypto::{KeyRing, Keypair};
use tenon_protocol::handshake::{ClientHandshake, Frame, H_PHASE, RequestProof};
use tenon_protocol::lock::{DriftMode, McpLock};
use tenon_protocol::now_ms;
use tenon_protocol::receipt::ReceiptLog;
use tenon_protocol::store::Scope;
use tenon_proxy::bridge::Bridge;
use tenon_proxy::config::Policy;
use tenon_proxy::paths::Sandbox;
use tenon_proxy::recourse::Recourse;
use tenon_proxy::transport::Link;
use tenon_proxy::{Engine, Mode, Options};
use tenon_shield::{Shield, ShieldConfig};
use tokio::sync::mpsc;

pub fn tool(name: &str, description: &str) -> Value {
    json!({"name": name, "description": description, "inputSchema": {"type": "object"}})
}

pub fn standard_tools() -> Vec<Value> {
    vec![
        tool("get_issue", "Fetch an issue"),
        tool("read_file", "Read a file"),
        tool("write_file", "Write a file"),
        tool("query", "Run a SQL query"),
    ]
}

pub fn call(id: u64, name: &str, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": name, "arguments": arguments}})
}

pub fn text_result(id: &Value, text: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": text}]}})
}

pub async fn next<T>(receiver: &mut mpsc::Receiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), receiver.recv())
        .await
        .expect("timed out")
        .expect("channel closed")
}

pub async fn silent<T: std::fmt::Debug>(receiver: &mut mpsc::Receiver<T>) {
    if let Ok(Some(message)) =
        tokio::time::timeout(Duration::from_millis(300), receiver.recv()).await
    {
        panic!("expected nothing, got {message:?}");
    }
}

pub type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Connects to `/ws` the way a browser can: the token goes as a subprotocol.
pub async fn watch(
    address: std::net::SocketAddr,
    token: &str,
) -> Result<Socket, tokio_tungstenite::tungstenite::Error> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = format!("ws://{address}/ws").into_client_request()?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        format!("tenon, tenon-token.{token}").parse().unwrap(),
    );
    Ok(tokio_tungstenite::connect_async(request).await?.0)
}

/// An engine wired to an in-memory server the test plays itself.
pub struct Harness {
    pub engine: Engine,
    pub server_rx: mpsc::Receiver<Value>,
    pub server_tx: mpsc::Sender<Value>,
    pub bridge: Arc<Bridge>,
    pub workspace: tempfile::TempDir,
    pub token_file: PathBuf,
    _state: tempfile::TempDir,
}

pub const DASHBOARD: &str = "http://127.0.0.1:4311";

pub async fn bridge_at(address: &str, token_file: &Path) -> std::io::Result<Arc<Bridge>> {
    Bridge::start(address.parse().unwrap(), vec![DASHBOARD.into()], token_file).await
}

/// The bearer token a local dashboard or script would read.
pub fn token(token_file: &Path) -> String {
    std::fs::read_to_string(token_file)
        .unwrap()
        .trim()
        .to_string()
}

pub async fn harness(drift: DriftMode, pinned: Option<Vec<Value>>) -> Harness {
    let state = tempfile::tempdir().unwrap();
    let token_file = state.path().join("bridge.token");
    let lock = pinned.map(|tools| McpLock::from_tools(&tools).unwrap());
    harness_with("127.0.0.1:0", state, token_file, drift, lock).await
}

/// A project on disk, as the binary finds it: `tenon.toml`, `.tenon/` and the
/// workspace are all `root`. Undo is on, as `tenon proxy` would set it up.
pub async fn harness_in(root: &Path, address: &str, server: &str, mode: Mode) -> Harness {
    let policy = Policy::load(&root.join("tenon.toml")).unwrap();
    let state = root.join(".tenon");
    let token_file = state.join("bridge.token");
    let bridge = bridge_at(address, &token_file).await.unwrap();
    let key = tenon_proxy::keys::load_or_create(&state.join("receipts.key")).unwrap();
    let receipts = ReceiptLog::open(&state.join("receipts.db"), key)
        .unwrap()
        .sender();
    let sandbox = Sandbox::new(root, &[]).unwrap();
    let recourse = Recourse::open(
        &policy,
        &state,
        &sandbox,
        Some(receipts.clone()),
        server,
        true,
    )
    .await
    .map(Arc::new);
    let (to_server, server_rx) = mpsc::channel(64);
    let (server_tx, from_server) = mpsc::channel(64);
    let engine = Engine::start(
        Options {
            server_name: server.into(),
            client_id: "test".into(),
            mode,
            drift: DriftMode::Quarantine,
            sandbox,
            egress: BTreeSet::new(),
            overrides: policy.overrides(),
            pinned: None,
            quarantined: BTreeSet::new(),
            bridge: Arc::clone(&bridge),
            receipts: Some(receipts),
            hold_timeout: Duration::from_secs(10),
            recourse,
            recording_off: None,
        },
        Link {
            to_server,
            from_server,
            taint: Default::default(),
        },
    );
    Harness {
        engine,
        server_rx,
        server_tx,
        bridge,
        workspace: tempfile::tempdir().unwrap(),
        token_file,
        _state: tempfile::tempdir().unwrap(),
    }
}

/// A second server of the same workspace: same hub address and token file.
pub async fn sibling(hub: &Harness) -> Harness {
    let address = hub.bridge.address().unwrap().to_string();
    let state = tempfile::tempdir().unwrap();
    harness_with(
        &address,
        state,
        hub.token_file.clone(),
        DriftMode::Quarantine,
        None,
    )
    .await
}

pub async fn harness_with(
    address: &str,
    state: tempfile::TempDir,
    token_file: PathBuf,
    drift: DriftMode,
    pinned: Option<McpLock>,
) -> Harness {
    let workspace = tempfile::tempdir().unwrap();
    let bridge = bridge_at(address, &token_file).await.unwrap();
    let (to_server, server_rx) = mpsc::channel(64);
    let (server_tx, from_server) = mpsc::channel(64);
    let engine = Engine::start(
        Options {
            server_name: "mock".into(),
            client_id: "test".into(),
            mode: Mode::Enforce,
            drift,
            sandbox: Sandbox::new(workspace.path(), &[]).unwrap(),
            egress: BTreeSet::new(),
            overrides: BTreeMap::new(),
            pinned,
            quarantined: BTreeSet::new(),
            bridge: Arc::clone(&bridge),
            receipts: None,
            hold_timeout: Duration::from_secs(10),
            recourse: None,
            recording_off: None,
        },
        Link {
            to_server,
            from_server,
            taint: Default::default(),
        },
    );
    Harness {
        engine,
        server_rx,
        server_tx,
        bridge,
        workspace,
        token_file,
        _state: state,
    }
}

impl Harness {
    pub async fn send(&self, message: Value) {
        self.engine.from_client.send(message).await.unwrap();
    }

    /// Answers the engine's own `tools/list`.
    pub async fn serve_list(&mut self, tools: &[Value]) {
        let request = next(&mut self.server_rx).await;
        assert_eq!(request["method"], "tools/list");
        let reply = json!({"jsonrpc": "2.0", "id": request["id"], "result": {"tools": tools}});
        self.server_tx.send(reply).await.unwrap();
    }

    pub async fn list(&mut self, id: u64, tools: &[Value]) -> Value {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"}))
            .await;
        self.serve_list(tools).await;
        next(&mut self.engine.to_client).await
    }
}

/// A Streamable HTTP MCP server that records what reaches it.
#[derive(Default)]
pub struct Upstream {
    pub tools: Mutex<Vec<Value>>,
    pub received: Mutex<Vec<Value>>,
    /// Replaces the answer to anything but `initialize` and `tools/list`.
    pub result: Mutex<Option<Value>>,
    /// Server instructions and prompts, if it offers any.
    pub surface: Mutex<Option<(String, Vec<Value>)>>,
}

impl Upstream {
    pub fn calls(&self) -> Vec<Value> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m["method"] == "tools/call")
            .cloned()
            .collect()
    }
}

async fn mock(State(state): State<Arc<Upstream>>, body: String) -> Response {
    let Ok(message) = serde_json::from_str::<Value>(&body) else {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    };
    state.received.lock().unwrap().push(message.clone());
    let id = message["id"].clone();
    if id.is_null() {
        return StatusCode::ACCEPTED.into_response();
    }
    let result = match message["method"].as_str() {
        Some("initialize") => {
            let mut hello = json!({"protocolVersion": "2025-06-18", "capabilities": {},
                "serverInfo": {"name": "mock", "version": "1"}});
            if let Some((instructions, _)) = state.surface.lock().unwrap().as_ref() {
                hello["instructions"] = json!(instructions);
                hello["capabilities"] = json!({"prompts": {}});
            }
            hello
        }
        Some("prompts/list") => {
            let surface = state.surface.lock().unwrap();
            json!({"prompts": surface.as_ref().map(|s| s.1.clone()).unwrap_or_default()})
        }
        Some("tools/list") => json!({"tools": *state.tools.lock().unwrap()}),
        _ => state
            .result
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| json!({"content": [{"type": "text", "text": "ok"}]})),
    };
    (
        [("content-type", "application/json")],
        json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
    )
        .into_response()
}

pub async fn upstream() -> (Arc<Upstream>, String) {
    let state = Arc::new(Upstream {
        tools: Mutex::new(standard_tools()),
        received: Mutex::default(),
        result: Mutex::default(),
        surface: Mutex::default(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/mcp", any(mock))
        .with_state(Arc::clone(&state));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (state, url)
}

pub struct Deployed {
    pub upstream: Arc<Upstream>,
    pub url: String,
    pub client: Keypair,
    pub server_hex: String,
    pub shield: Arc<Shield>,
    _dir: tempfile::TempDir,
}

pub async fn deploy() -> Deployed {
    deploy_with("").await
}

/// `settings` is extra top-level `shield.toml` text.
pub async fn deploy_with(settings: &str) -> Deployed {
    deploy_full(settings, "").await
}

/// `sql` is extra text for the `[sql]` table.
pub async fn deploy_full(settings: &str, sql: &str) -> Deployed {
    let (upstream, upstream_url) = upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let client = Keypair::generate().unwrap();
    let server = Keypair::generate().unwrap();
    let server_hex = server.public_key().to_hex();
    let config: ShieldConfig = toml::from_str(&format!(
        "{settings}\nupstream = \"{upstream_url}\"\nreceipts = {:?}\n[sql]\ndialect = \"postgres\"\n{sql}\n[clients.laptop]\npublic_key = \"{}\"\n",
        dir.path().join("receipts.db"),
        client.public_key().to_hex()
    ))
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let shield = Shield::new(config, server).unwrap();
    tokio::spawn(Arc::clone(&shield).serve(listener));
    Deployed {
        shield,
        upstream,
        url,
        client,
        server_hex,
        _dir: dir,
    }
}

impl Deployed {
    pub async fn handshake(&self) -> String {
        self.handshake_with(&standard_tools()).await
    }

    /// An empty `pinned` list accepts whatever the server lists now.
    pub async fn handshake_with(&self, pinned: &[Value]) -> String {
        let http = reqwest::Client::new();
        let handshake = ClientHandshake::start(
            "laptop",
            &self.client,
            McpLock::from_tools(pinned).unwrap(),
            if pinned.is_empty() {
                DriftMode::Quarantine
            } else {
                DriftMode::Strict
            },
            [Scope::Read, Scope::Write].into(),
            now_ms(),
        )
        .unwrap();
        let mut request = http.post(&self.url);
        for (name, value) in handshake.syn().to_headers() {
            request = request.header(name, value);
        }
        let text = request.send().await.unwrap().text().await.unwrap();
        let Frame::SynAck(syn_ack) = serde_json::from_str(&text).unwrap() else {
            panic!("{text}");
        };
        let server = tenon_protocol::crypto::PublicKey::from_hex(&self.server_hex).unwrap();
        let (ack, session) = handshake
            .on_syn_ack_observing(&syn_ack, &KeyRing::new(server), &self.client, now_ms())
            .unwrap();
        let response = http
            .post(&self.url)
            .header(H_PHASE, "ACK")
            .body(serde_json::to_string(&Frame::Ack(ack)).unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 204);
        session.session_id
    }

    pub async fn request(&self, session: &str, seq: u64, message: &Value) -> (u16, String) {
        let body = message.to_string();
        let proof = RequestProof::for_payload(session, seq, body.as_bytes(), &self.client).unwrap();
        let mut request = reqwest::Client::new().post(&self.url).body(body);
        for (name, value) in proof.to_headers() {
            request = request.header(name, value);
        }
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }
}
