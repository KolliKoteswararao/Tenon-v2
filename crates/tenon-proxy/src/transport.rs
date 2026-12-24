//! Upstream connections. Each is a pair of channels, so the engine does not
//! care whether a server is a child process, a URL or a shielded URL.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{Value, json};
use tenon_protocol::crypto::{KeyRing, Keypair, PublicKey};
use tenon_protocol::handshake::{
    ClientHandshake, ClientSession, Frame, H_PHASE, H_TAINT, HandshakeError, RequestProof,
    RstReason, SynAck, Taint, TaintBody,
};
use tenon_protocol::lock::{DriftMode, McpLock};
use tenon_protocol::now_ms;
use tenon_protocol::store::Scope;
use tenon_protocol::taint::{TaintBarrier, TaintState};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::config::{ServerSpec, expand};
use crate::mcp::{self, ParamHeaders};
use crate::policy::Mode;
use crate::rpc;
use crate::sse::SseParser;

const DEPTH: usize = 256;

pub struct Link {
    pub to_server: mpsc::Sender<Value>,
    pub from_server: mpsc::Receiver<Value>,
    /// This connection's taint. A shield session renewed by the transport
    /// carries it over.
    pub taint: TaintBarrier,
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("could not start `{0}`: {1}")]
    Spawn(String, std::io::Error),
    #[error("the server entry has neither a command nor a url")]
    Empty,
    #[error("HTTP transport failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("shield handshake failed: {0}")]
    Handshake(#[from] HandshakeError),
    #[error("shield refused the handshake: {0}")]
    Refused(String),
}

/// Finds `program` the way a shell would, including `npx` → `npx.cmd`.
pub fn resolve_program(program: &str) -> Option<PathBuf> {
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let candidates = |base: PathBuf| {
        if cfg!(windows) && base.extension().is_none() {
            extensions
                .iter()
                .map(|e| PathBuf::from(format!("{}{e}", base.display())))
                .find(|p| p.is_file())
        } else {
            base.is_file().then_some(base)
        }
    };
    if program.contains(['/', '\\']) {
        return candidates(PathBuf::from(program));
    }
    std::env::split_paths(&std::env::var_os("PATH")?).find_map(|dir| candidates(dir.join(program)))
}

/// Runs the server as a child. One task writes its stdin, one reads stdout and
/// one drains stderr so the child can never block on a full pipe.
pub fn stdio(spec: &ServerSpec) -> Result<Link, TransportError> {
    let program = expand(spec.command.as_deref().ok_or(TransportError::Empty)?);
    let resolved = resolve_program(&program).unwrap_or_else(|| PathBuf::from(&program));
    let mut child = Command::new(resolved)
        .args(spec.args.iter().map(|a| expand(a)))
        .envs(spec.env.iter().map(|(k, v)| (k, expand(v))))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| TransportError::Spawn(program.clone(), e))?;
    let pipe = || TransportError::Spawn(program.clone(), std::io::Error::other("no pipe"));
    let mut stdin = child.stdin.take().ok_or_else(pipe)?;
    let stdout = child.stdout.take().ok_or_else(pipe)?;
    let stderr = child.stderr.take().ok_or_else(pipe)?;

    let (to_server, mut outgoing) = mpsc::channel::<Value>(DEPTH);
    let (incoming, from_server) = mpsc::channel(DEPTH);
    let name = spec.name.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).split(b'\n');
        while let Ok(Some(line)) = lines.next_segment().await {
            eprintln!("[{name}] {}", String::from_utf8_lossy(&line).trim_end());
        }
    });
    tokio::spawn(async move {
        let mut lines = BufReader::new(stdout).split(b'\n');
        while let Ok(Some(line)) = lines.next_segment().await {
            match serde_json::from_slice::<Value>(&line) {
                Ok(message) if message.is_object() => {
                    if incoming.send(message).await.is_err() {
                        break;
                    }
                }
                _ => eprintln!("tenon: dropped a line from the server that is not JSON-RPC"),
            }
        }
    });
    tokio::spawn(async move {
        while let Some(message) = outgoing.recv().await {
            let mut line = message.to_string();
            line.push('\n');
            if stdin.write_all(line.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
                break;
            }
        }
        // Closing stdin asks the server to exit; insist if it does not.
        drop(stdin);
        if tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .is_err()
        {
            let _ = child.kill().await;
        }
    });
    Ok(Link {
        to_server,
        from_server,
        taint: TaintBarrier::new(),
    })
}

/// One connection's state: replaced as a whole when a shield session is renewed.
#[derive(Default)]
struct Session {
    /// Set for a shield session; every request is then signed.
    id: Option<String>,
    seq: AtomicU64,
    /// `Mcp-Session-Id` and `MCP-Protocol-Version`, learnt from `initialize`.
    mcp: Mutex<(Option<String>, Option<String>)>,
}

/// What it takes to open a shield session again.
struct Renewal {
    identity: ShieldIdentity,
    pinned: McpLock,
    drift: DriftMode,
    mode: Mode,
    taint: TaintBarrier,
    /// The client's `initialize` request, replayed into a new session.
    hello: Mutex<Option<Value>>,
    one_at_a_time: tokio::sync::Mutex<()>,
}

#[derive(Clone)]
struct Http {
    client: reqwest::Client,
    url: String,
    headers: Arc<BTreeMap<String, String>>,
    shield: Option<Arc<Renewal>>,
    session: Arc<RwLock<Arc<Session>>>,
    /// From the tool lists seen on this connection.
    params: Arc<RwLock<ParamHeaders>>,
}

enum Failure {
    /// The shield says, over its own signature, that the session is gone. It
    /// refused the request, so sending it again cannot run it twice.
    Expired,
    Other(String),
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

const EXPIRED: &str = "the shield session expired or was reset and could not be renewed";

fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    // A redirect could carry the configured credentials somewhere else.
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .build()
}

impl Http {
    fn current(&self) -> Arc<Session> {
        Arc::clone(&self.session.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn request(
        &self,
        session: &Session,
        method: reqwest::Method,
        payload: &[u8],
        message: &Value,
    ) -> Result<reqwest::RequestBuilder, String> {
        let mut request = self
            .client
            .request(method, &self.url)
            .header("accept", "application/json, text/event-stream");
        for (name, value) in self.headers.iter() {
            request = request.header(name, value);
        }
        let stateless = mcp::headers(
            message,
            &self.params.read().unwrap_or_else(PoisonError::into_inner),
        );
        // A stateless request describes itself; an older one is described by
        // what its `initialize` negotiated.
        if stateless.is_empty() {
            let (upstream, version) = session
                .mcp
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(upstream) = upstream {
                request = request.header("mcp-session-id", upstream);
            }
            if let Some(version) = version {
                request = request.header(mcp::H_VERSION, version);
            }
        }
        for (name, value) in stateless {
            request = request.header(name, value);
        }
        if let (Some(renewal), Some(id)) = (&self.shield, &session.id) {
            let seq = session.seq.fetch_add(1, Ordering::SeqCst);
            let proof = RequestProof::for_payload(id, seq, payload, &renewal.identity.keypair)
                .map_err(|e| e.to_string())?;
            for (name, value) in proof.to_headers() {
                request = request.header(name, value);
            }
        }
        Ok(request)
    }

    /// Whether `text` is the shield's signed word that `session` is gone.
    fn expired(&self, session: &Session, text: &str) -> bool {
        let (Some(renewal), Ok(Frame::Rst(rst))) = (&self.shield, serde_json::from_str(text))
        else {
            return false;
        };
        let keys = KeyRing::new(renewal.identity.server_key.clone());
        rst.verify(&keys, now_ms()).is_ok()
            && rst.body.reason == RstReason::SessionUnknown
            && rst.body.session_id == session.id
    }

    /// Replaces `stale` with a new session, once however many requests noticed.
    async fn renew(
        &self,
        stale: &Arc<Session>,
        incoming: &mpsc::Sender<Value>,
    ) -> Result<Arc<Session>, String> {
        let Some(renewal) = &self.shield else {
            return Err(EXPIRED.into());
        };
        let _one = renewal.one_at_a_time.lock().await;
        let current = self.current();
        if !Arc::ptr_eq(&current, stale) {
            return Ok(current);
        }
        let (session, _) = establish(self, renewal)
            .await
            .map_err(|e| format!("{EXPIRED}: {e}"))?;
        let fresh = Arc::new(session);
        let hello = renewal
            .hello
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        // Greeted before anyone else can use the new session.
        if let Some(mut hello) = hello {
            hello["id"] = json!(format!("{}renew", rpc::INTERNAL_ID));
            let (sink, mut replies) = mpsc::channel(DEPTH);
            let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
            for message in [hello, ready] {
                if self.post_in(&fresh, &message, &sink).await.is_err() {
                    return Err(EXPIRED.into());
                }
            }
            while let Ok(reply) = replies.try_recv() {
                if reply.get("error").is_some() {
                    return Err(format!("{EXPIRED}: initialize failed"));
                }
            }
        }
        *self.session.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&fresh);
        eprintln!("tenon: the shield session expired; a new one is open");
        tokio::spawn(self.clone().listen(incoming.clone()));
        Ok(fresh)
    }

    async fn deliver(&self, session: &Session, message: &Value, incoming: &mpsc::Sender<Value>) {
        if let Value::Object(object) = message {
            if let Some(tools) = message["result"]["tools"].as_array() {
                let mut params = self.params.write().unwrap_or_else(PoisonError::into_inner);
                params.learn(tools);
            }
            if object.get("id").is_some()
                && let Some(version) = message["result"]["protocolVersion"].as_str()
            {
                session.mcp.lock().unwrap_or_else(PoisonError::into_inner).1 =
                    Some(version.to_string());
            }
            let _ = incoming.send(message.clone()).await;
        }
    }

    async fn read_stream(
        &self,
        session: &Session,
        response: reqwest::Response,
        incoming: &mpsc::Sender<Value>,
    ) -> Result<(), String> {
        let mut parser = SseParser::default();
        let mut body = response.bytes_stream();
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            for data in parser.push(&chunk).map_err(str::to_string)? {
                if let Ok(message) = serde_json::from_str::<Value>(&data) {
                    self.deliver(session, &message, incoming).await;
                }
            }
        }
        Ok(())
    }

    async fn post(&self, message: Value, incoming: &mpsc::Sender<Value>) -> Result<(), String> {
        if let Some(renewal) = &self.shield
            && rpc::method(&message) == Some("initialize")
        {
            *renewal.hello.lock().unwrap_or_else(PoisonError::into_inner) = Some(message.clone());
        }
        let session = self.current();
        match self.post_in(&session, &message, incoming).await {
            Ok(()) => Ok(()),
            Err(Failure::Other(error)) => Err(error),
            Err(Failure::Expired) => {
                let fresh = self.renew(&session, incoming).await?;
                match self.post_in(&fresh, &message, incoming).await {
                    Ok(()) => Ok(()),
                    Err(Failure::Other(error)) => Err(error),
                    Err(Failure::Expired) => Err(EXPIRED.into()),
                }
            }
        }
    }

    async fn post_in(
        &self,
        session: &Session,
        message: &Value,
        incoming: &mpsc::Sender<Value>,
    ) -> Result<(), Failure> {
        let payload = message.to_string().into_bytes();
        let response = self
            .request(session, reqwest::Method::POST, &payload, message)?
            .header("content-type", "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if let Some(upstream) = response
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            session.mcp.lock().unwrap_or_else(PoisonError::into_inner).0 =
                Some(upstream.to_string());
        }
        let status = response.status();
        let streamed = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        if status.is_success() && streamed {
            return Ok(self.read_stream(session, response, incoming).await?);
        }
        let text = response.text().await.map_err(|e| e.to_string())?;
        match serde_json::from_str::<Value>(&text) {
            Ok(mut reply) if reply.get("jsonrpc").is_some() => {
                // A server that rejects a request before reading it answers
                // with a null id, which nothing would be waiting for.
                if !status.is_success()
                    && rpc::id(&reply).is_none()
                    && rpc::method(message).is_some()
                    && let Some(id) = rpc::id(message)
                {
                    reply["id"] = id.clone();
                }
                self.deliver(session, &reply, incoming).await;
                Ok(())
            }
            _ if status.is_success() => Ok(()),
            _ if self.expired(session, &text) => Err(Failure::Expired),
            _ => Err(format!("server answered {status}: {text}").into()),
        }
    }

    /// The optional server-to-client stream.
    async fn listen(self, incoming: mpsc::Sender<Value>) {
        let session = self.current();
        let Ok(request) = self.request(&session, reqwest::Method::GET, b"", &Value::Null) else {
            return;
        };
        if let Ok(response) = request.send().await
            && response.status().is_success()
        {
            let _ = self.read_stream(&session, response, &incoming).await;
        }
    }
}

fn run_http(http: Http, taint: TaintBarrier) -> Link {
    let (to_server, mut outgoing) = mpsc::channel::<Value>(DEPTH);
    let (incoming, from_server) = mpsc::channel(DEPTH);
    tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        // Stateless requests still open, by id: closing one cancels it.
        let mut open: HashMap<String, tokio::task::AbortHandle> = HashMap::new();
        while let Some(message) = outgoing.recv().await {
            if rpc::method(&message) == Some("notifications/cancelled")
                && let Some(task) = open.remove(&message["params"]["requestId"].to_string())
            {
                task.abort();
                continue;
            }
            let stateless = mcp::version(&message).is_some();
            let http = http.clone();
            let incoming = incoming.clone();
            let id = rpc::id(&message).cloned();
            let key = id.as_ref().map(Value::to_string);
            let method = rpc::method(&message).map(str::to_string);
            let is_request = id.is_some() && method.is_some();
            let send = async move {
                if let Err(error) = http.post(message, &incoming).await {
                    eprintln!("tenon: {error}");
                    if let (Some(id), Some(_)) = (id, &method) {
                        let _ = incoming.send(rpc::error(&id, rpc::BLOCKED, error)).await;
                    }
                } else if method.as_deref() == Some("notifications/initialized") {
                    tokio::spawn(http.listen(incoming));
                }
            };
            // Notifications keep their order; requests run side by side.
            if is_request {
                let key = stateless.then(|| key.clone()).flatten();
                let task = tasks.spawn(send);
                if let Some(key) = key {
                    open.insert(key, task);
                }
                open.retain(|_, task| !task.is_finished());
            } else {
                send.await;
            }
            while tasks.try_join_next().is_some() {}
        }
    });
    Link {
        to_server,
        from_server,
        taint,
    }
}

fn base(spec: &ServerSpec) -> Result<Http, TransportError> {
    Ok(Http {
        client: http_client()?,
        url: expand(spec.url.as_deref().ok_or(TransportError::Empty)?),
        headers: Arc::new(
            spec.headers
                .iter()
                .map(|(k, v)| (k.clone(), expand(v)))
                .collect(),
        ),
        shield: None,
        session: Arc::default(),
        params: Arc::default(),
    })
}

/// Streamable HTTP to a server without a shield.
pub fn http(spec: &ServerSpec) -> Result<Link, TransportError> {
    Ok(run_http(base(spec)?, TaintBarrier::new()))
}

pub struct ShieldIdentity {
    pub client_id: String,
    pub keypair: Keypair,
    pub server_key: PublicKey,
}

async fn frame(response: reqwest::Response) -> Result<Frame, TransportError> {
    let status = response.status();
    let text = response.text().await?;
    serde_json::from_str(&text).map_err(|_| TransportError::Refused(format!("{status} {text}")))
}

async fn syn(
    http: &Http,
    identity: &ShieldIdentity,
    pinned: McpLock,
    mode: DriftMode,
) -> Result<(ClientHandshake, SynAck), TransportError> {
    let scope = [Scope::Read, Scope::Write, Scope::Shell, Scope::Network].into();
    let handshake = ClientHandshake::start(
        &identity.client_id,
        &identity.keypair,
        pinned,
        mode,
        scope,
        now_ms(),
    )?;
    let mut request = http.client.post(&http.url);
    for (name, value) in handshake.syn().to_headers() {
        request = request.header(name, value);
    }
    match frame(request.send().await?).await? {
        Frame::SynAck(syn_ack) => Ok((handshake, syn_ack)),
        Frame::Rst(rst) => Err(TransportError::Refused(format!(
            "{:?}: {}",
            rst.body.reason, rst.body.detail
        ))),
        _ => Err(TransportError::Refused("unexpected frame".into())),
    }
}

/// Reads a shield's live tool map without opening a session, for `tenon lock`.
pub async fn shield_tools(
    spec: &ServerSpec,
    identity: &ShieldIdentity,
) -> Result<McpLock, TransportError> {
    let http = base(spec)?;
    let empty = McpLock::from_tools(&[]).map_err(HandshakeError::from)?;
    let (handshake, syn_ack) = syn(&http, identity, empty, DriftMode::Quarantine).await?;
    // Verifies the signature and nonce; the ACK is deliberately never sent.
    handshake.on_syn_ack_observing(
        &syn_ack,
        &KeyRing::new(identity.server_key.clone()),
        &identity.keypair,
        now_ms(),
    )?;
    Ok(syn_ack.body.lock)
}

pub struct Shielded {
    pub link: Link,
    pub session: ClientSession,
}

/// The 3-way handshake, declaring any taint already held.
async fn establish(
    http: &Http,
    renewal: &Renewal,
) -> Result<(Session, ClientSession), TransportError> {
    let identity = &renewal.identity;
    let (handshake, syn_ack) = syn(http, identity, renewal.pinned.clone(), renewal.drift).await?;
    let keys = KeyRing::new(identity.server_key.clone());
    let answer = match renewal.mode {
        Mode::Enforce => handshake.on_syn_ack(&syn_ack, &keys, &identity.keypair, now_ms()),
        Mode::Audit => handshake.on_syn_ack_observing(&syn_ack, &keys, &identity.keypair, now_ms()),
    };
    let (ack, session) = match answer {
        Ok(accepted) => accepted,
        Err(error) => {
            let rst = error.to_rst(
                Some(syn_ack.body.session_id.clone()),
                None,
                &identity.keypair,
                now_ms(),
            );
            if let Ok(rst) = rst
                && let Ok(body) = serde_json::to_string(&Frame::Rst(rst))
            {
                let _ = http
                    .client
                    .post(&http.url)
                    .header(H_PHASE, "RST")
                    .body(body)
                    .send()
                    .await;
            }
            return Err(error.into());
        }
    };
    let refused = |e: &dyn std::fmt::Display| TransportError::Refused(e.to_string());
    let body = serde_json::to_string(&Frame::Ack(ack)).map_err(|e| refused(&e))?;
    let mut request = http.client.post(&http.url).header(H_PHASE, "ACK");
    if renewal.taint.state() == TaintState::Tainted {
        let carried = Taint::sign(
            TaintBody {
                session_id: session.session_id.clone(),
                client_id: identity.client_id.clone(),
                taint: TaintState::Tainted,
                timestamp_ms: now_ms(),
            },
            &identity.keypair,
        )
        .map_err(|e| refused(&e))?;
        let value = serde_json::to_string(&carried).map_err(|e| refused(&e))?;
        request = request.header(H_TAINT, value);
    }
    let response = request.body(body).send().await?;
    if !response.status().is_success() {
        return Err(TransportError::Refused(response.text().await?));
    }
    let state = Session {
        id: Some(session.session_id.clone()),
        seq: AtomicU64::new(1),
        mcp: Mutex::default(),
    };
    Ok((state, session))
}

/// Completes the 3-way handshake, then signs every request.
pub async fn shielded(
    spec: &ServerSpec,
    identity: ShieldIdentity,
    pinned: McpLock,
    drift: DriftMode,
    mode: Mode,
) -> Result<Shielded, TransportError> {
    let taint = TaintBarrier::new();
    let renewal = Arc::new(Renewal {
        identity,
        pinned,
        drift,
        mode,
        taint: taint.clone(),
        hello: Mutex::default(),
        one_at_a_time: tokio::sync::Mutex::default(),
    });
    let mut http = base(spec)?;
    let (state, session) = establish(&http, &renewal).await?;
    http.session = Arc::new(RwLock::new(Arc::new(state)));
    http.shield = Some(renewal);
    Ok(Shielded {
        link: run_http(http, taint),
        session,
    })
}
