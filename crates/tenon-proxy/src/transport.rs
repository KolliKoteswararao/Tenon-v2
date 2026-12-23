//! Upstream connections. Each is a pair of channels, so the engine does not
//! care whether a server is a child process, a URL or a shielded URL.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::Value;
use tenon_protocol::crypto::{KeyRing, Keypair, PublicKey};
use tenon_protocol::handshake::{
    ClientHandshake, ClientSession, Frame, H_PHASE, HandshakeError, RequestProof, SynAck,
};
use tenon_protocol::lock::{DriftMode, McpLock};
use tenon_protocol::now_ms;
use tenon_protocol::store::Scope;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::config::{ServerSpec, expand};
use crate::policy::Mode;
use crate::rpc;
use crate::sse::SseParser;

const DEPTH: usize = 256;

pub struct Link {
    pub to_server: mpsc::Sender<Value>,
    pub from_server: mpsc::Receiver<Value>,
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
    })
}

/// An authenticated shield session.
struct Signer {
    keypair: Keypair,
    session_id: String,
    seq: AtomicU64,
}

#[derive(Clone)]
struct Http {
    client: reqwest::Client,
    url: String,
    headers: Arc<BTreeMap<String, String>>,
    signer: Option<Arc<Signer>>,
    /// `Mcp-Session-Id` and `MCP-Protocol-Version`, learnt from `initialize`.
    mcp: Arc<Mutex<(Option<String>, Option<String>)>>,
}

fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    // A redirect could carry the configured credentials somewhere else.
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .build()
}

impl Http {
    fn request(
        &self,
        method: reqwest::Method,
        payload: &[u8],
    ) -> Result<reqwest::RequestBuilder, String> {
        let mut request = self
            .client
            .request(method, &self.url)
            .header("accept", "application/json, text/event-stream");
        for (name, value) in self.headers.iter() {
            request = request.header(name, value);
        }
        let (session, version) = self
            .mcp
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(session) = session {
            request = request.header("mcp-session-id", session);
        }
        if let Some(version) = version {
            request = request.header("mcp-protocol-version", version);
        }
        if let Some(signer) = &self.signer {
            let seq = signer.seq.fetch_add(1, Ordering::SeqCst);
            let proof =
                RequestProof::for_payload(&signer.session_id, seq, payload, &signer.keypair)
                    .map_err(|e| e.to_string())?;
            for (name, value) in proof.to_headers() {
                request = request.header(name, value);
            }
        }
        Ok(request)
    }

    async fn deliver(&self, message: &Value, incoming: &mpsc::Sender<Value>) {
        if let Value::Object(object) = message {
            if object.get("id").is_some()
                && let Some(version) = message["result"]["protocolVersion"].as_str()
            {
                self.mcp.lock().unwrap_or_else(PoisonError::into_inner).1 =
                    Some(version.to_string());
            }
            let _ = incoming.send(message.clone()).await;
        }
    }

    async fn read_stream(
        &self,
        response: reqwest::Response,
        incoming: &mpsc::Sender<Value>,
    ) -> Result<(), String> {
        let mut parser = SseParser::default();
        let mut body = response.bytes_stream();
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            for data in parser.push(&chunk).map_err(str::to_string)? {
                if let Ok(message) = serde_json::from_str::<Value>(&data) {
                    self.deliver(&message, incoming).await;
                }
            }
        }
        Ok(())
    }

    async fn post(&self, message: Value, incoming: &mpsc::Sender<Value>) -> Result<(), String> {
        let payload = message.to_string().into_bytes();
        let response = self
            .request(reqwest::Method::POST, &payload)?
            .header("content-type", "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if let Some(session) = response
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            self.mcp.lock().unwrap_or_else(PoisonError::into_inner).0 = Some(session.to_string());
        }
        let status = response.status();
        let streamed = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));
        if status.is_success() && streamed {
            return self.read_stream(response, incoming).await;
        }
        let text = response.text().await.map_err(|e| e.to_string())?;
        match serde_json::from_str::<Value>(&text) {
            Ok(reply) if reply.get("jsonrpc").is_some() => {
                self.deliver(&reply, incoming).await;
                Ok(())
            }
            _ if status.is_success() => Ok(()),
            _ if self.signer.is_some() && text.contains("SESSION_UNKNOWN") => Err(
                "the shield session expired or was reset; restart this MCP server to reconnect"
                    .into(),
            ),
            _ => Err(format!("server answered {status}: {text}")),
        }
    }

    /// The optional server-to-client stream.
    async fn listen(self, incoming: mpsc::Sender<Value>) {
        let Ok(request) = self.request(reqwest::Method::GET, b"") else {
            return;
        };
        if let Ok(response) = request.send().await
            && response.status().is_success()
        {
            let _ = self.read_stream(response, &incoming).await;
        }
    }
}

fn run_http(http: Http) -> Link {
    let (to_server, mut outgoing) = mpsc::channel::<Value>(DEPTH);
    let (incoming, from_server) = mpsc::channel(DEPTH);
    tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        while let Some(message) = outgoing.recv().await {
            let http = http.clone();
            let incoming = incoming.clone();
            let id = rpc::id(&message).cloned();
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
                tasks.spawn(send);
            } else {
                send.await;
            }
            while tasks.try_join_next().is_some() {}
        }
    });
    Link {
        to_server,
        from_server,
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
        signer: None,
        mcp: Arc::default(),
    })
}

/// Streamable HTTP to a server without a shield.
pub fn http(spec: &ServerSpec) -> Result<Link, TransportError> {
    Ok(run_http(base(spec)?))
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

/// Completes the 3-way handshake, then signs every request.
pub async fn shielded(
    spec: &ServerSpec,
    identity: ShieldIdentity,
    pinned: McpLock,
    drift: DriftMode,
    mode: Mode,
) -> Result<Shielded, TransportError> {
    let mut http = base(spec)?;
    let (handshake, syn_ack) = syn(&http, &identity, pinned, drift).await?;
    let keys = KeyRing::new(identity.server_key.clone());
    let answer = match mode {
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
    let body = serde_json::to_string(&Frame::Ack(ack))
        .map_err(|e| TransportError::Refused(e.to_string()))?;
    let response = http
        .client
        .post(&http.url)
        .header(H_PHASE, "ACK")
        .body(body)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(TransportError::Refused(response.text().await?));
    }
    http.signer = Some(Arc::new(Signer {
        keypair: identity.keypair,
        session_id: session.session_id.clone(),
        seq: AtomicU64::new(1),
    }));
    Ok(Shielded {
        link: run_http(http),
        session,
    })
}
