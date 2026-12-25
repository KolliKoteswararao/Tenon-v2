//! The reverse proxy itself.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tenon_protocol::canonical::sha256_hex;
use tenon_protocol::crypto::{Keypair, PublicKey};
use tenon_protocol::handshake::{
    Frame, H_PHASE, H_SESSION_ID, H_TAINT, HandshakeError, RequestProof, ServerGate, Syn, Taint,
};
use tenon_protocol::lock::{DriftMode, McpLock};
use tenon_protocol::now_ms;
use tenon_protocol::quota::QuotaPolicy;
use tenon_protocol::receipt::{Decision, Event, ReceiptLog};
use tenon_protocol::sanitize::strip_hidden;
use tenon_protocol::store::{InMemoryStore, Scope, SessionStore, StoreError};
use tenon_protocol::taint::{OrderingBarrier, TaintState};
use tenon_proxy::Mode;
use tenon_proxy::classify::{ToolProfile, profile};
use tenon_proxy::mcp::{self, ParamHeaders};
use tenon_proxy::rpc;
use tenon_proxy::sse::{self, SseParser};
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard};

use crate::config::ShieldConfig;
use crate::sql::{check_read_only, may_be_sql};
use crate::upstream::{MCP_SESSION, MCP_VERSION, Upstream};

const MAX_BODY: usize = 4 * 1024 * 1024;
/// Rejections of unproven callers that are signed and recorded: a burst, then
/// this many a minute.
const REFUSALS_PER_MINUTE: u64 = 30;

/// A token bucket shared by every unproven caller, so the receipt database
/// cannot be grown by sending rubbish, from one address or from many.
struct Refusals {
    tokens: u64,
    refilled_ms: u64,
    unrecorded: u64,
}

impl Refusals {
    fn take(&mut self, now_ms: u64) -> Option<u64> {
        let step = 60_000 / REFUSALS_PER_MINUTE;
        let earned = now_ms.saturating_sub(self.refilled_ms) / step;
        if earned > 0 {
            self.tokens = (self.tokens + earned).min(REFUSALS_PER_MINUTE);
            self.refilled_ms = now_ms;
        }
        if self.tokens == 0 {
            self.unrecorded += 1;
            return None;
        }
        self.tokens -= 1;
        Some(std::mem::take(&mut self.unrecorded))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ShieldError {
    #[error("invalid configuration: {0}")]
    Config(String),
}

fn config_error(error: impl std::fmt::Display) -> ShieldError {
    ShieldError::Config(error.to_string())
}

/// What the upstream listed when a session began.
#[derive(Clone)]
struct Catalog {
    lock: McpLock,
    descriptions: HashMap<String, String>,
    params: ParamHeaders,
}

struct Live {
    catalog: Catalog,
    order: OrderingBarrier,
    /// The upstream's `Mcp-Session-Id`, bound to this Tenon session.
    upstream_session: Mutex<Option<String>>,
}

#[allow(dead_code, reason = "held only for its Drop")]
enum Turn {
    Read(OwnedRwLockReadGuard<()>),
    Write(OwnedRwLockWriteGuard<()>),
}

pub struct Shield {
    config: ShieldConfig,
    gate: ServerGate,
    store: Arc<InMemoryStore>,
    upstream: Upstream,
    pinned: Option<McpLock>,
    receipts: ReceiptLog,
    /// Catalogs of handshakes awaiting their `ACK`.
    pending: Mutex<HashMap<String, (u64, Catalog)>>,
    sessions: Mutex<HashMap<String, Arc<Live>>>,
    port: Mutex<u16>,
    refusals: Mutex<Refusals>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes invisible text and credentials from every string.
fn scrub_strings(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(tenon_scanner::secrets::redact(&strip_hidden(text).0)),
        Value::Array(items) => Value::Array(items.iter().map(scrub_strings).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), scrub_strings(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Puts `key` back byte for byte if it really is base64.
fn keep_base64(original: &Value, clean: &mut Value, key: &str) {
    let encoded = original[key].as_str().is_some_and(|text| {
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-\r\n".contains(&b))
    });
    if encoded && let Some(slot) = clean.get_mut(key) {
        *slot = original[key].clone();
    }
}

/// An MCP content block, or a list of them.
fn keep_blocks(original: &Value, clean: &mut Value) {
    if let (Some(items), Some(cleaned)) = (original.as_array(), clean.as_array_mut()) {
        for (item, slot) in items.iter().zip(cleaned) {
            keep_blocks(item, slot);
        }
        return;
    }
    let mime = original["mimeType"].as_str().unwrap_or_default();
    match original["type"].as_str() {
        Some(kind @ ("image" | "audio")) if mime.split('/').next() == Some(kind) => {
            keep_base64(original, clean, "data");
        }
        Some("resource") => {
            if let Some(resource) = clean.get_mut("resource")
                && original["resource"]["uri"].is_string()
            {
                keep_base64(&original["resource"], resource, "blob");
            }
        }
        _ => {}
    }
}

/// [`scrub_strings`], except that binary payloads survive where the protocol
/// puts them. The same key names anywhere else are ordinary text.
fn scrub(message: &Value) -> Value {
    let mut clean = scrub_strings(message);
    // Opaque to everyone but the server, which gets it back byte for byte.
    if message["result"]["resultType"] == "input_required"
        && message["result"]["requestState"].is_string()
    {
        clean["result"]["requestState"] = message["result"]["requestState"].clone();
    }
    if let Some(slot) = clean.pointer_mut("/result/content") {
        keep_blocks(&message["result"]["content"], slot);
    }
    if let Some(items) = message["result"]["contents"].as_array()
        && let Some(cleaned) = clean
            .pointer_mut("/result/contents")
            .and_then(Value::as_array_mut)
    {
        for (item, slot) in items.iter().zip(cleaned) {
            if item["uri"].is_string() {
                keep_base64(item, slot, "blob");
            }
        }
    }
    for part in ["result", "params"] {
        if let Some(items) = message[part]["messages"].as_array()
            && let Some(cleaned) = clean
                .get_mut(part)
                .and_then(|p| p.get_mut("messages"))
                .and_then(Value::as_array_mut)
        {
            for (item, slot) in items.iter().zip(cleaned) {
                if let Some(content) = slot.get_mut("content") {
                    keep_blocks(&item["content"], content);
                }
            }
        }
    }
    clean
}

fn json_response(status: StatusCode, body: String) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

struct Request {
    live: Arc<Live>,
    session_id: String,
    client_id: String,
    message: Value,
    tool: Option<String>,
    profile: ToolProfile,
}

impl Shield {
    pub fn new(config: ShieldConfig, keypair: Keypair) -> Result<Arc<Self>, ShieldError> {
        let limits = &config.session;
        if limits.idle_timeout_secs == 0 || limits.max_lifetime_secs == 0 {
            return Err(config_error("session timeouts must be at least 1 second"));
        }
        let quota = QuotaPolicy {
            read_per_minute: config.quota.read_per_minute,
            write_per_minute: config.quota.write_per_minute,
        };
        let max_ms = limits.max_lifetime_secs.saturating_mul(1000);
        let idle_ms = limits.idle_timeout_secs.saturating_mul(1000);
        let store = Arc::new(InMemoryStore::new(quota, max_ms).with_idle_timeout(idle_ms));
        let scopes = if config.guard.scopes.is_empty() {
            [Scope::Read, Scope::Write, Scope::Shell, Scope::Network].into()
        } else {
            config.guard.scopes.clone()
        };
        if let Some(parent) = config.receipts.parent() {
            tenon_protocol::state_dir::create_all(parent).map_err(config_error)?;
        }
        let receipt_key = Keypair::from_secret_hex(&keypair.secret_hex()).map_err(config_error)?;
        let receipts = ReceiptLog::open(&config.receipts, receipt_key).map_err(config_error)?;
        let gate = ServerGate::new(keypair, Arc::clone(&store) as Arc<dyn SessionStore>, scopes);
        let now = now_ms();
        for (id, client) in &config.clients {
            let key = |hex: &str| PublicKey::from_hex(hex).map_err(config_error);
            // Built oldest first: rotating to the current key retires each.
            let mut keys = Vec::new();
            for previous in &client.previous {
                keys.push((key(&previous.public_key)?, previous.accept_until_ms));
            }
            let current = key(&client.public_key)?;
            match keys.first() {
                None => gate.clients.register(id, current),
                Some((first, _)) => {
                    gate.clients.register(id, first.clone());
                    let until = keys.iter().map(|k| k.1).collect::<Vec<_>>();
                    let chain = keys.iter().skip(1).map(|k| k.0.clone()).chain([current]);
                    for (next, accept_until) in chain.zip(until) {
                        let grace = accept_until.saturating_sub(now);
                        gate.clients
                            .update(id, |ring| ring.rotate(next, now, grace))
                            .map_err(config_error)?;
                    }
                }
            }
            for revoked in &client.revoked {
                let kid = key(revoked)?.kid();
                gate.clients
                    .update(id, |ring| ring.revoke(&kid, 0))
                    .map_err(config_error)?;
            }
        }
        let pinned = config
            .lock_file
            .as_deref()
            .map(|path: &Path| McpLock::load(path).map_err(config_error))
            .transpose()?;
        let upstream =
            Upstream::new(&config.upstream, &config.upstream_headers).map_err(config_error)?;
        Ok(Arc::new(Self {
            config,
            gate,
            store,
            upstream,
            pinned,
            receipts,
            pending: Mutex::default(),
            sessions: Mutex::default(),
            port: Mutex::new(0),
            refusals: Mutex::new(Refusals {
                tokens: REFUSALS_PER_MINUTE,
                refilled_ms: now_ms(),
                unrecorded: 0,
            }),
        }))
    }

    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        *locked(&self.port) = listener.local_addr()?.port();
        let reaper = tokio::spawn(reap_forever(Arc::downgrade(&self)));
        let app = Router::new()
            .route("/mcp", any(handle))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .with_state(self);
        let served = axum::serve(listener, app).await;
        reaper.abort();
        served
    }

    /// Drops expired sessions with their replay windows and tool catalogs.
    /// Returns how many sessions went.
    pub fn evict_expired(&self, now_ms: u64) -> usize {
        let dead = self.store.reap(now_ms);
        locked(&self.pending).retain(|_, (expires, _)| now_ms < *expires);
        let mut sessions = locked(&self.sessions);
        for id in &dead {
            sessions.remove(id);
        }
        // A session expired lazily by a lookup leaves only its catalog behind.
        let before = sessions.len();
        sessions.retain(|id, _| self.store.contains(id));
        dead.len() + (before - sessions.len())
    }

    /// Sessions whose state is still in memory.
    pub fn session_count(&self) -> usize {
        locked(&self.sessions).len()
    }

    fn enforcing(&self) -> bool {
        self.config.mode == Mode::Enforce
    }

    /// `Host` must always be expected. `Origin` is judged only when present,
    /// since only browsers send it and only browsers can be rebound.
    fn origin_ok(&self, headers: &HeaderMap) -> bool {
        let text = |name: header::HeaderName| headers.get(name).map(|v| v.to_str().ok());
        let port = *locked(&self.port);
        let guard = &self.config.guard;
        let host_ok = matches!(text(header::HOST), Some(Some(host)) if
            [format!("127.0.0.1:{port}"), format!("localhost:{port}"), format!("[::1]:{port}")]
                .iter()
                .chain(&guard.allowed_hosts)
                .any(|allowed| allowed.eq_ignore_ascii_case(host)));
        let origin_ok = match text(header::ORIGIN) {
            None => true,
            Some(origin) => origin.is_some_and(|o| guard.allowed_origins.iter().any(|a| a == o)),
        };
        host_ok && origin_ok
    }

    async fn record(
        &self,
        session_id: &str,
        client_id: &str,
        tool: Option<&str>,
        decision: Decision,
        payload: &[u8],
        detail: &str,
    ) {
        let taint = match self.store.session(session_id, now_ms()).await {
            Ok(session) => session.taint,
            Err(_) => TaintState::Clean,
        };
        let event = Event {
            timestamp_ms: now_ms(),
            session_id: session_id.to_string(),
            client_id: client_id.to_string(),
            tool: tool.map(str::to_string),
            decision,
            taint,
            request_sha256: sha256_hex(payload),
            detail: detail.to_string(),
        };
        if let Err(error) = self.receipts.append(event).await {
            eprintln!("tenon: receipt not written: {error}");
        }
    }

    /// A signed `RST`, and a receipt that the attempt happened.
    async fn reject(
        &self,
        error: &HandshakeError,
        session_id: Option<String>,
        in_reply_to: Option<String>,
        payload: &[u8],
    ) -> Response {
        self.reset(error, session_id, in_reply_to, payload, &error.to_string())
            .await
    }

    /// [`Self::reject`] for a caller that has proven nothing. Past the limit
    /// nothing is written and the status is 429. The signed `RST` still goes
    /// out, so a flood cannot stop an honest proxy from starting over.
    async fn refuse_unproven(
        &self,
        error: &HandshakeError,
        session_id: Option<String>,
        in_reply_to: Option<String>,
        payload: &[u8],
    ) -> Response {
        let unrecorded = locked(&self.refusals).take(now_ms());
        let Some(unrecorded) = unrecorded else {
            return self.signed_rst(
                StatusCode::TOO_MANY_REQUESTS,
                error,
                session_id,
                in_reply_to,
            );
        };
        let mut detail = error.to_string();
        if unrecorded > 0 {
            detail.push_str(&format!(" ({unrecorded} earlier rejections not recorded)"));
        }
        self.reset(error, session_id, in_reply_to, payload, &detail)
            .await
    }

    async fn reset(
        &self,
        error: &HandshakeError,
        session_id: Option<String>,
        in_reply_to: Option<String>,
        payload: &[u8],
        detail: &str,
    ) -> Response {
        let session = session_id.clone().unwrap_or_default();
        self.record(&session, "", None, Decision::Rst, payload, detail)
            .await;
        self.signed_rst(StatusCode::UNAUTHORIZED, error, session_id, in_reply_to)
    }

    fn signed_rst(
        &self,
        status: StatusCode,
        error: &HandshakeError,
        session_id: Option<String>,
        in_reply_to: Option<String>,
    ) -> Response {
        match error.to_rst(session_id, in_reply_to, self.gate.keypair(), now_ms()) {
            Ok(rst) => json_response(
                status,
                serde_json::to_string(&Frame::Rst(rst)).unwrap_or_default(),
            ),
            Err(_) => status.into_response(),
        }
    }

    async fn catalog(&self) -> Result<Catalog, String> {
        let tools = self.upstream.list_tools().await?;
        let lock = McpLock::from_tools(&tools).map_err(|e| e.to_string())?;
        let descriptions = tools
            .iter()
            .filter_map(|t| {
                let name = t["name"].as_str()?;
                let description = t["description"].as_str().unwrap_or_default();
                Some((name.to_string(), strip_hidden(description).0))
            })
            .collect();
        let mut params = ParamHeaders::default();
        params.learn(&tools);
        Ok(Catalog {
            lock,
            descriptions,
            params,
        })
    }

    async fn syn(&self, headers: &HeaderMap) -> Response {
        let get = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let Ok(syn) = Syn::from_headers(get) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let now = now_ms();
        let nonce = Some(syn.body.nonce.clone());
        // Strangers must not cause any upstream traffic.
        if let Err(error) = self.gate.authenticate_syn(&syn, now) {
            return self.refuse_unproven(&error, None, nonce, b"").await;
        }
        let catalog = match self.catalog().await {
            Ok(catalog) => catalog,
            Err(error) => {
                eprintln!("tenon: upstream unavailable: {error}");
                return (StatusCode::BAD_GATEWAY, "upstream unavailable").into_response();
            }
        };
        match self.gate.accept_syn(&syn, &catalog.lock, now_ms()).await {
            Ok(syn_ack) => {
                let mut pending = locked(&self.pending);
                pending.retain(|_, (expires, _)| now < *expires);
                pending.insert(
                    syn_ack.body.session_id.clone(),
                    (now + tenon_protocol::MAX_SKEW_MS, catalog),
                );
                json_response(
                    StatusCode::OK,
                    serde_json::to_string(&Frame::SynAck(syn_ack)).unwrap_or_default(),
                )
            }
            Err(error) => self.reject(&error, None, nonce, b"").await,
        }
    }

    async fn ack(&self, headers: &HeaderMap, body: &[u8]) -> Response {
        let Ok(Frame::Ack(ack)) = serde_json::from_slice::<Frame>(body) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let session = match self.gate.accept_ack(&ack, now_ms()).await {
            Ok(session) => session,
            Err(error) => {
                let id = Some(ack.body.session_id.clone());
                return self.refuse_unproven(&error, id, None, body).await;
            }
        };
        let Some((_, catalog)) = locked(&self.pending).remove(&session.session_id) else {
            return StatusCode::GONE.into_response();
        };
        if let Some(value) = headers.get(H_TAINT) {
            let carried = value
                .to_str()
                .ok()
                .and_then(|v| serde_json::from_str::<Taint>(v).ok())
                .ok_or(HandshakeError::Mismatch("unreadable taint"))
                .and_then(|frame| self.gate.carried_taint(&frame, &session, now_ms()));
            match carried {
                Ok(true) => {
                    let _ = self.store.mark_tainted(&session.session_id).await;
                }
                Ok(false) => {}
                Err(error) => {
                    let _ = self.store.remove(&session.session_id).await;
                    let id = Some(session.session_id);
                    return self.reject(&error, id, None, body).await;
                }
            }
        }
        // The shield's own pin applies whatever the client accepted.
        if let Some(pinned) = &self.pinned {
            let diff = pinned.diff(&catalog.lock);
            let drifted: BTreeSet<String> = diff
                .added
                .iter()
                .cloned()
                .chain(diff.changed.iter().map(|c| c.tool.clone()))
                .collect();
            if !drifted.is_empty() && !self.enforcing() {
                eprintln!("tenon: audit: schema drift in {drifted:?}");
            } else if !drifted.is_empty() {
                if self.config.drift == DriftMode::Strict {
                    let _ = self.store.remove(&session.session_id).await;
                    let error = HandshakeError::SchemaDrift(diff);
                    return self
                        .reject(&error, Some(session.session_id), None, body)
                        .await;
                }
                let _ = self.store.quarantine(&session.session_id, &drifted).await;
            }
        }
        self.record(
            &session.session_id,
            &session.client_id,
            None,
            Decision::Allow,
            body,
            "handshake complete",
        )
        .await;
        locked(&self.sessions).insert(
            session.session_id,
            Arc::new(Live {
                catalog,
                order: OrderingBarrier::new(),
                upstream_session: Mutex::default(),
            }),
        );
        StatusCode::NO_CONTENT.into_response()
    }

    /// Verifies the proof, applies quotas and policy, and takes a turn.
    async fn admit(
        &self,
        headers: &HeaderMap,
        method: &Method,
        body: &[u8],
    ) -> Result<(Request, Turn), Response> {
        let get = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let session_id = get(H_SESSION_ID);
        let Ok(proof) = RequestProof::from_headers(get, body) else {
            let error = HandshakeError::Mismatch("request carries no handshake proof");
            return Err(self.refuse_unproven(&error, session_id, None, body).await);
        };
        let message = if method == Method::POST {
            // Batches would smuggle calls past the per-call checks.
            match serde_json::from_slice::<Value>(body) {
                Ok(message) if message.is_object() => message,
                _ => return Err(StatusCode::BAD_REQUEST.into_response()),
            }
        } else {
            Value::Null
        };
        let live = locked(&self.sessions).get(&proof.body.session_id).cloned();
        let Some(live) = live else {
            let error = HandshakeError::Store(StoreError::SessionUnknown);
            return Err(self.refuse_unproven(&error, session_id, None, body).await);
        };
        let call = rpc::method(&message) == Some("tools/call");
        let tool = call.then(|| {
            message["params"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        });
        let profile = tool.as_deref().map_or(
            ToolProfile {
                scope: Scope::Read,
                untrusted: false,
            },
            |name| self.profile_of(&live, name, &message),
        );
        let admitted = self
            .gate
            .admit(&proof, body, tool.as_deref(), profile.scope, now_ms())
            .await;
        let session = match admitted {
            Ok(session) => session,
            Err(HandshakeError::Store(
                error @ (StoreError::Quarantined(_)
                | StoreError::UnlistedTool(_)
                | StoreError::ScopeDenied(_)
                | StoreError::QuotaExceeded { .. }),
            )) => {
                let id = rpc::id(&message).cloned().unwrap_or(Value::Null);
                self.record(
                    &proof.body.session_id,
                    "",
                    tool.as_deref(),
                    Decision::Block,
                    body,
                    &error.to_string(),
                )
                .await;
                return Err(json_response(
                    StatusCode::OK,
                    rpc::error(&id, rpc::BLOCKED, format!("tenon shield: {error}")).to_string(),
                ));
            }
            Err(error) => {
                return Err(self.refuse_unproven(&error, session_id, None, body).await);
            }
        };
        let exclusive = profile.scope != Scope::Read || profile.untrusted;
        // A notification or an answer to the server never waits its turn: the
        // request holding the turn may be waiting for it. Nor does a
        // subscription, which stays open for as long as the client listens.
        let turn = if rpc::id(&message).is_some()
            && rpc::method(&message).is_some_and(|m| m != mcp::LISTEN)
        {
            if exclusive {
                Turn::Write(live.order.write().await)
            } else {
                Turn::Read(live.order.read().await)
            }
        } else {
            Turn::Read(OrderingBarrier::new().read().await)
        };
        Ok((
            Request {
                live,
                session_id: session.session_id,
                client_id: session.client_id,
                message,
                tool,
                profile,
            },
            turn,
        ))
    }

    fn sql_arguments<'v>(&self, message: &'v Value) -> Vec<&'v str> {
        let Some(sql) = &self.config.sql else {
            return Vec::new();
        };
        let mut found = Vec::new();
        rpc::strings(&message["params"]["arguments"], "", &mut found);
        found
            .into_iter()
            .filter(|(key, _)| sql.arguments.iter().any(|a| a.eq_ignore_ascii_case(key)))
            .map(|(_, text)| text)
            .collect()
    }

    /// The listed SQL tools only.
    fn sql_tool(&self, tool: &str) -> bool {
        self.config
            .sql
            .as_ref()
            .is_some_and(|s| s.tools.contains(tool))
    }

    fn profile_of(&self, live: &Live, tool: &str, message: &Value) -> ToolProfile {
        let overrides = self
            .config
            .tools
            .iter()
            .map(|(name, t)| (name.clone(), t.classes.clone()))
            .filter(|(_, classes)| !classes.is_empty())
            .collect();
        let description = live
            .catalog
            .descriptions
            .get(tool)
            .map_or("", String::as_str);
        let arguments = &message["params"]["arguments"];
        let mut found = profile(tool, description, arguments, &overrides);
        // A query the guard proves read-only is a read, but only for a tool the
        // operator says runs SQL: any tool can be handed a `query` argument.
        // A shell or network tool stays one whatever it is handed.
        let guarded = self.config.sql.as_ref().is_some_and(|s| s.read_only);
        if guarded
            && self.enforcing()
            && self.sql_tool(tool)
            && !matches!(found.scope, Scope::Shell | Scope::Network)
            && !self.sql_arguments(message).is_empty()
        {
            found.scope = Scope::Read;
        }
        found
    }

    /// Content policy for a call that is already authenticated.
    async fn refusal(&self, request: &Request) -> Option<String> {
        let sql = self.config.sql.as_ref().filter(|s| s.read_only)?;
        if let Some(tool) = &request.tool {
            let mut queries = self.sql_arguments(&request.message);
            if self.sql_tool(tool) {
                let mut found = Vec::new();
                rpc::strings(&request.message["params"]["arguments"], "", &mut found);
                queries.extend(
                    found
                        .into_iter()
                        .map(|(_, text)| text)
                        .filter(|text| may_be_sql(text, sql.dialect)),
                );
            }
            for query in queries {
                if let Err(violation) = check_read_only(query, sql.dialect) {
                    return Some(violation.to_string());
                }
            }
        }
        None
    }

    async fn taint_refusal(&self, request: &Request) -> Option<String> {
        let tainted = self
            .store
            .session(&request.session_id, now_ms())
            .await
            .is_ok_and(|s| s.taint == TaintState::Tainted);
        (tainted && matches!(request.profile.scope, Scope::Shell | Scope::Network))
            .then(|| "shell and network tools are closed in a tainted session".to_string())
    }

    /// Judges one message coming back from the upstream.
    async fn inspect(&self, request: &Request, message: Value) -> Value {
        let method = rpc::method(&message);
        if method == Some("notifications/tools/list_changed") {
            match self.catalog().await {
                Ok(catalog) => {
                    let diff = request.live.catalog.lock.diff(&catalog.lock);
                    let changed: BTreeSet<String> = diff
                        .changed
                        .iter()
                        .map(|c| c.tool.clone())
                        .chain(diff.added.iter().cloned())
                        .collect();
                    self.drifted(request, &changed).await;
                }
                // Unable to check: nothing may be called.
                Err(_) => {
                    let all = request.live.catalog.lock.tools.keys().cloned().collect();
                    self.drifted(request, &all).await;
                }
            }
            return message;
        }
        let answers_call = method.is_none() && request.tool.is_some();
        let found = rpc::carries_injection(&message) || (answers_call && request.profile.untrusted);
        if found {
            let _ = self.store.mark_tainted(&request.session_id).await;
        }
        if method.is_none() && rpc::method(&request.message) == Some("tools/list") {
            return self.visible_tools(request, message).await;
        }
        scrub(&message)
    }

    /// Tool definitions go out exactly as the upstream wrote them: the client
    /// checks their hashes against its lock, and cleans them itself before the
    /// model sees them. Only quarantined tools are withheld.
    async fn visible_tools(&self, request: &Request, mut message: Value) -> Value {
        if let Some(tools) = message["result"]["tools"].as_array() {
            let session = self.store.session(&request.session_id, now_ms()).await;
            // No session left (strict drift) means nothing is shown.
            let visible: Vec<Value> = match session {
                Ok(session) => tools
                    .iter()
                    .filter(|tool| {
                        let name = tool["name"].as_str();
                        name.is_some_and(|n| !session.quarantined.contains(n))
                    })
                    .cloned()
                    .collect(),
                Err(_) => Vec::new(),
            };
            message["result"]["tools"] = json!(visible);
        }
        message
    }

    /// Checks a `tools/list` page against what the session was shown.
    async fn check_listing(&self, request: &Request, message: &Value) {
        if rpc::method(&request.message) != Some("tools/list") {
            return;
        }
        let Some(tools) = message["result"]["tools"].as_array() else {
            return;
        };
        let changed: BTreeSet<String> = match McpLock::from_tools(tools) {
            Ok(page) => page
                .tools
                .iter()
                .filter(|(name, tool)| {
                    let known = request.live.catalog.lock.tools.get(*name);
                    known.is_none_or(|k| k.hash != tool.hash)
                })
                .map(|(name, _)| name.clone())
                .collect(),
            Err(_) => request.live.catalog.lock.tools.keys().cloned().collect(),
        };
        self.drifted(request, &changed).await;
    }

    async fn drifted(&self, request: &Request, tools: &BTreeSet<String>) {
        if tools.is_empty() {
            return;
        }
        let detail = format!("schema drift in {tools:?}");
        if !self.enforcing() {
            eprintln!("tenon: audit: {detail}");
            return;
        }
        let decision = if self.config.drift == DriftMode::Strict {
            let _ = self.store.remove(&request.session_id).await;
            locked(&self.sessions).remove(&request.session_id);
            Decision::Rst
        } else {
            let _ = self.store.quarantine(&request.session_id, tools).await;
            Decision::Block
        };
        self.record(
            &request.session_id,
            &request.client_id,
            None,
            decision,
            b"",
            &detail,
        )
        .await;
    }

    async fn process(&self, request: &Request, message: Value) -> Value {
        self.check_listing(request, &message).await;
        self.inspect(request, message).await
    }

    async fn forward(
        self: Arc<Self>,
        headers: &HeaderMap,
        method: Method,
        request: Request,
        turn: Turn,
    ) -> Response {
        let mut upstream = if method == Method::POST {
            // Re-encoded from the parsed value, so the upstream cannot read a
            // duplicated key differently from the way it was checked.
            self.upstream.post(&request.message)
        } else {
            let method = if method == Method::GET {
                reqwest::Method::GET
            } else {
                reqwest::Method::DELETE
            };
            self.upstream.request(method)
        };
        // Built from the message that was checked, not copied from the caller.
        let stateless = mcp::headers(&request.message, &request.live.catalog.params);
        if stateless.is_empty() {
            if let Some(version) = headers.get(MCP_VERSION).and_then(|v| v.to_str().ok()) {
                upstream = upstream.header(MCP_VERSION, version);
            }
            if let Some(wanted) = headers.get(MCP_SESSION).and_then(|v| v.to_str().ok()) {
                let bound = locked(&request.live.upstream_session).clone();
                if bound.as_deref() != Some(wanted) {
                    return (StatusCode::NOT_FOUND, "unknown upstream session").into_response();
                }
                upstream = upstream.header(MCP_SESSION, wanted);
            }
        }
        for (name, value) in stateless {
            upstream = upstream.header(name, value);
        }
        let Ok(response) = upstream.send().await else {
            return (StatusCode::BAD_GATEWAY, "upstream unavailable").into_response();
        };
        let status =
            StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let session = response
            .headers()
            .get(MCP_SESSION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(session) = &session
            && rpc::method(&request.message) == Some("initialize")
        {
            *locked(&request.live.upstream_session) = Some(session.clone());
        }
        let streamed = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("text/event-stream"));

        let mut reply = if streamed {
            let start = (
                response.bytes_stream(),
                SseParser::default(),
                Some(turn),
                request,
                self,
            );
            let events = stream::unfold(
                start,
                |(mut body, mut parser, mut turn, request, shield)| async move {
                    let chunk = body.next().await?.ok()?;
                    // An expired or reset session gets nothing more.
                    shield
                        .store
                        .session(&request.session_id, now_ms())
                        .await
                        .ok()?;
                    let mut out = String::new();
                    for data in parser.push(&chunk).ok()? {
                        let Ok(message) = serde_json::from_str::<Value>(&data) else {
                            continue;
                        };
                        let answered = message.get("method").is_none()
                            && message.get("id") == request.message.get("id");
                        let checked = shield.process(&request, message).await;
                        out.push_str(&sse::event(&checked.to_string()));
                        // The turn ends with the answer, not with the stream.
                        if answered {
                            turn = None;
                        }
                    }
                    let next = (body, parser, turn, request, shield);
                    Some((Ok::<_, std::convert::Infallible>(out), next))
                },
            );
            (
                status,
                [(header::CONTENT_TYPE, "text/event-stream")],
                Body::from_stream(events),
            )
                .into_response()
        } else {
            let Ok(text) = response.text().await else {
                return (StatusCode::BAD_GATEWAY, "upstream failed").into_response();
            };
            match serde_json::from_str::<Value>(&text) {
                Ok(message) => {
                    let checked = self.process(&request, message).await;
                    json_response(status, checked.to_string())
                }
                Err(_) if text.trim().is_empty() => status.into_response(),
                // Unparsed bytes would skip the scrubber.
                Err(_) => (StatusCode::BAD_GATEWAY, "upstream sent non-JSON").into_response(),
            }
        };
        if let Some(session) = session.and_then(|s| s.parse().ok()) {
            reply.headers_mut().insert(MCP_SESSION, session);
        }
        reply
    }
}

async fn reap_forever(shield: std::sync::Weak<Shield>) {
    let Some(period) = shield.upgrade().map(|s| {
        let limits = &s.config.session;
        let shortest = limits.idle_timeout_secs.min(limits.max_lifetime_secs);
        Duration::from_secs(shortest.clamp(1, 60))
    }) else {
        return;
    };
    let mut ticks = tokio::time::interval(period);
    loop {
        ticks.tick().await;
        let Some(shield) = shield.upgrade() else {
            return;
        };
        shield.evict_expired(now_ms());
    }
}

async fn handle(
    State(shield): State<Arc<Shield>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !shield.origin_ok(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if ![Method::POST, Method::GET, Method::DELETE].contains(&method) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    match headers.get(H_PHASE).and_then(|v| v.to_str().ok()) {
        Some("SYN") => shield.syn(&headers).await,
        Some("ACK") => shield.ack(&headers, &body).await,
        // Unauthenticated, so it changes and records nothing; the pending
        // handshake expires unused.
        Some("RST") => StatusCode::NO_CONTENT.into_response(),
        _ => {
            let (request, turn) = match shield.admit(&headers, &method, &body).await {
                Ok(admitted) => admitted,
                Err(response) => return response,
            };
            if method == Method::POST && rpc::must_drop(&request.message) {
                shield
                    .record(
                        &request.session_id,
                        &request.client_id,
                        request.tool.as_deref(),
                        Decision::Block,
                        &body,
                        "dropped: only a notification may omit its id",
                    )
                    .await;
                return StatusCode::ACCEPTED.into_response();
            }
            let id = rpc::id(&request.message).cloned().unwrap_or(Value::Null);
            let get = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            if let Some(reason) = mcp::mismatch(get, &request.message) {
                let error = rpc::error(&id, mcp::HEADER_MISMATCH, reason);
                return json_response(StatusCode::BAD_REQUEST, error.to_string());
            }
            let mut refusal = shield.refusal(&request).await;
            if refusal.is_none() {
                refusal = shield.taint_refusal(&request).await;
            }
            if let Some(reason) = refusal {
                let decision = if shield.enforcing() {
                    Decision::Block
                } else {
                    Decision::Allow
                };
                shield
                    .record(
                        &request.session_id,
                        &request.client_id,
                        request.tool.as_deref(),
                        decision,
                        &body,
                        &reason,
                    )
                    .await;
                if shield.enforcing() {
                    let error = rpc::error(&id, rpc::BLOCKED, format!("tenon shield: {reason}"));
                    return json_response(StatusCode::OK, error.to_string());
                }
            } else if request.tool.is_some() {
                shield
                    .record(
                        &request.session_id,
                        &request.client_id,
                        request.tool.as_deref(),
                        Decision::Allow,
                        &body,
                        "",
                    )
                    .await;
            }
            if method == Method::DELETE {
                let _ = shield.store.remove(&request.session_id).await;
                locked(&shield.sessions).remove(&request.session_id);
            }
            shield.forward(&headers, method, request, turn).await
        }
    }
}
