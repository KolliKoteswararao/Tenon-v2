//! The gateway between one MCP client and one server.
//!
//! Client messages are read by one task, in order. Reads are forwarded at once;
//! anything that changes state goes through a single write lane that first
//! waits for every untrusted response still in flight.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use serde_json::{Value, json};
use tenon_protocol::canonical::sha256_hex;
use tenon_protocol::crypto::random_hex;
use tenon_protocol::lock::{DriftMode, DriftVerdict, McpLock, Surface};
use tenon_protocol::now_ms;
use tenon_protocol::receipt::{Decision, Event, ReceiptSender, UndoInfo};
use tenon_protocol::sanitize::sanitize_value;
use tenon_protocol::store::Scope;
use tenon_protocol::taint::{TaintBarrier, TaintState, UntrustedCall};
use tenon_recourse::blast_radius::Footprint;
use tenon_recourse::lanes::Lane;
use tenon_recourse::rollback::{Call, Executed};
use tenon_recourse::wal::{CallInfo, Plan, Prepared, Response};
use tenon_scanner::tools::Class;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::bridge::{Bridge, Compensation, HoldOutcome};
use crate::classify::{ToolProfile, profile};
use crate::mcp;
use crate::paths::Sandbox;
use crate::policy::{Mode, Verdict, describe_change, judge_call, may_send, visible};
use crate::recourse::{Placement, Recourse};
use crate::rpc;
use crate::transport::Link;

const DEPTH: usize = 256;
/// A write gives up if an untrusted response never arrives.
const BARRIER_TIMEOUT: Duration = Duration::from_secs(120);
const LIST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a server may take to answer an inverse call.
const COMPENSATE_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_PAGES: usize = 100;

pub struct Options {
    pub server_name: String,
    pub client_id: String,
    pub mode: Mode,
    pub drift: DriftMode,
    pub sandbox: Sandbox,
    pub egress: BTreeSet<String>,
    pub overrides: std::collections::BTreeMap<String, BTreeSet<Class>>,
    /// The approved tools for this server, if any were ever pinned.
    pub pinned: Option<McpLock>,
    /// Tools already refused by the shield handshake.
    pub quarantined: BTreeSet<String>,
    pub bridge: Arc<Bridge>,
    pub receipts: Option<ReceiptSender>,
    pub hold_timeout: Duration,
    /// Lanes, snapshots and limits. `None` leaves calls as the checks decide.
    pub recourse: Option<Arc<Recourse>>,
    /// What to tell the agent when its calls cannot be recorded or undone.
    pub recording_off: Option<String>,
}

#[derive(Default)]
struct Catalog {
    /// As shown to the model: cleaned, without refused tools.
    visible: Vec<Value>,
    /// Name to description, for every tool the server lists.
    tools: HashMap<String, String>,
    blocked: BTreeSet<String>,
    /// How long the server said its list stays good, and who it says it is.
    ttl_ms: u64,
    server_info: Value,
}

struct Pending {
    guard: Option<UntrustedCall>,
    untrusted: bool,
    /// The server has been given the request, so an answer can be its answer.
    sent: bool,
    method: String,
    /// The write-ahead frame the answer completes.
    frame: Option<Box<Prepared>>,
    /// The answer has to say that recording is off.
    warn: bool,
}

struct Job {
    id: Value,
    message: Value,
    tool: String,
    scope: Scope,
    untrusted: bool,
}

struct Shared {
    options: Options,
    session_id: String,
    barrier: TaintBarrier,
    server: Mutex<Option<mpsc::Sender<Value>>>,
    client: mpsc::Sender<Value>,
    pending: Mutex<HashMap<String, Pending>>,
    internal: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    /// Prompts last listed with a definition other than the approved one.
    changed_prompts: Mutex<BTreeSet<String>>,
    /// Ids of queued writes the client has given up on.
    cancelled: Mutex<BTreeSet<String>>,
    catalog: RwLock<Option<Arc<Catalog>>>,
    /// The `_meta` of a stateless client's latest request, repeated on the
    /// gateway's own requests. `None` for a client that said `initialize`.
    client_meta: Mutex<Option<Value>>,
    refresh: tokio::sync::Mutex<()>,
    /// Bumped by every `list_changed`, so a fetch already running is redone.
    generation: AtomicU64,
    next_internal: AtomicU64,
    killed: AtomicBool,
    /// A call of this session has been told that recording is off.
    warned: AtomicBool,
}

/// A running gateway: send it client messages, receive what the client gets.
pub struct Engine {
    pub from_client: mpsc::Sender<Value>,
    pub to_client: mpsc::Receiver<Value>,
    shared: Option<Arc<Shared>>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Engine {
    /// Answers every request with `reason` and never contacts a server. This is
    /// how enforce mode fails closed before launch.
    pub fn refusing(reason: String) -> Self {
        let (from_client, mut requests) = mpsc::channel::<Value>(DEPTH);
        let (client, to_client) = mpsc::channel(DEPTH);
        eprintln!("tenon: BLOCKED: {reason}");
        tokio::spawn(async move {
            while let Some(message) = requests.recv().await {
                if let (Some(id), Some(_)) = (rpc::id(&message), rpc::method(&message)) {
                    let _ = client.send(rpc::error(id, rpc::BLOCKED, &reason)).await;
                }
            }
        });
        Self {
            from_client,
            to_client,
            shared: None,
        }
    }

    pub fn start(options: Options, link: Link) -> Self {
        let (from_client, mut requests) = mpsc::channel(DEPTH);
        let (client, to_client) = mpsc::channel(DEPTH);
        let (lane, mut jobs) = mpsc::channel::<Job>(DEPTH);
        let session_id = random_hex::<16>().unwrap_or_else(|_| now_ms().to_string());
        let shared = Arc::new(Shared {
            options,
            session_id,
            barrier: link.taint,
            changed_prompts: Mutex::default(),
            server: Mutex::new(Some(link.to_server)),
            client,
            pending: Mutex::default(),
            internal: Mutex::default(),
            cancelled: Mutex::default(),
            catalog: RwLock::default(),
            client_meta: Mutex::default(),
            refresh: tokio::sync::Mutex::default(),
            generation: AtomicU64::new(0),
            next_internal: AtomicU64::new(0),
            killed: AtomicBool::new(false),
            warned: AtomicBool::new(false),
        });

        // Inverse calls asked for over the bridge, one at a time.
        if let Some(journal) = shared.options.recourse.as_ref().and_then(|r| r.journal()) {
            let (inverse, mut asked) = mpsc::channel::<Compensation>(DEPTH);
            shared
                .options
                .bridge
                .serve_undo(journal.clone(), &shared.options.server_name, inverse);
            let this = Arc::downgrade(&shared);
            tokio::spawn(async move {
                while let Some(request) = asked.recv().await {
                    let Some(this) = this.upgrade() else { break };
                    let done = this.compensate(request.call).await;
                    let _ = request.reply.send(done);
                }
            });
        }

        let this = Arc::clone(&shared);
        tokio::spawn(async move {
            while let Some(job) = jobs.recv().await {
                this.run_write(job).await;
            }
        });
        let this = Arc::clone(&shared);
        tokio::spawn(async move {
            // Reads being checked. The checks touch the filesystem, so they run
            // beside this loop and a slow one stalls nothing else.
            let mut reads = JoinSet::new();
            while let Some(message) = requests.recv().await {
                this.on_client(message, &lane, &mut reads).await;
                while reads.try_join_next().is_some() {}
            }
            while reads.join_next().await.is_some() {}
            // The client is gone: let the server go too.
            locked(&this.server).take();
        });
        let this = Arc::clone(&shared);
        let mut from_server = link.from_server;
        tokio::spawn(async move {
            while let Some(message) = from_server.recv().await {
                Shared::on_server(&this, message).await;
            }
            this.fail_all("the server closed the connection").await;
        });
        Self {
            from_client,
            to_client,
            shared: Some(shared),
        }
    }

    pub fn taint_state(&self) -> TaintState {
        self.shared
            .as_ref()
            .map_or(TaintState::Clean, |s| s.barrier.state())
    }

    pub fn is_killed(&self) -> bool {
        self.shared
            .as_ref()
            .is_none_or(|s| s.killed.load(Ordering::SeqCst))
    }
}

/// The answer to the client's `tools/list`. A stateless client requires the
/// result to say it is complete and how long it may be cached; the list is this
/// session's own, so nothing else may share it.
fn listing(catalog: &Catalog, stateless: bool) -> Value {
    let mut result = json!({"tools": catalog.visible});
    if stateless {
        result["resultType"] = json!("complete");
        result["ttlMs"] = json!(catalog.ttl_ms);
        result["cacheScope"] = json!("private");
        if !catalog.server_info.is_null() {
            result["_meta"] = json!({mcp::META_SERVER: catalog.server_info});
        }
    }
    result
}

impl Shared {
    fn enforcing(&self) -> bool {
        self.options.mode == Mode::Enforce
    }

    async fn reply(&self, message: Value) {
        let _ = self.client.send(message).await;
    }

    async fn forward(&self, message: Value) -> bool {
        let server = locked(&self.server).clone();
        match server {
            Some(server) => server.send(message).await.is_ok(),
            None => false,
        }
    }

    fn publish(&self, mut event: Value) {
        event["session_id"] = json!(self.session_id);
        event["server"] = json!(self.options.server_name);
        event["taint"] = json!(self.barrier.state());
        event["timestamp_ms"] = json!(now_ms());
        self.options.bridge.emit(event);
    }

    async fn record(&self, tool: Option<&str>, decision: Decision, request: &Value, detail: &str) {
        self.record_call(tool, decision, request, detail, None)
            .await;
    }

    /// [`record`](Self::record) for a tool call that has been placed in a lane.
    async fn record_call(
        &self,
        tool: Option<&str>,
        decision: Decision,
        request: &Value,
        detail: &str,
        lane: Option<Lane>,
    ) {
        self.append_record(tool, decision, request, detail, self.undo_info(lane))
            .await;
    }

    fn undo_info(&self, lane: Option<Lane>) -> Option<UndoInfo> {
        lane.zip(self.options.recourse.as_ref())
            .map(|(lane, recourse)| recourse.info(lane))
    }

    async fn append_record(
        &self,
        tool: Option<&str>,
        decision: Decision,
        request: &Value,
        detail: &str,
        undo: Option<UndoInfo>,
    ) {
        let lane = undo.as_ref().map(|u| u.lane.clone());
        let mut event = json!({
            "type": "decision",
            "tool": tool,
            "decision": decision,
            "reason": detail,
            "mode": self.options.mode,
        });
        if let Some(lane) = lane {
            event["lane"] = json!(lane);
        }
        if let Some(receipts) = &self.options.receipts {
            let receipt = receipts
                .append_with(
                    Event {
                        timestamp_ms: now_ms(),
                        session_id: self.session_id.clone(),
                        client_id: self.options.client_id.clone(),
                        tool: tool.map(str::to_string),
                        decision,
                        taint: self.barrier.state(),
                        request_sha256: sha256_hex(request.to_string().as_bytes()),
                        detail: detail.to_string(),
                    },
                    undo,
                )
                .await;
            match receipt {
                Ok(receipt) => event["receipt_hash"] = json!(receipt.hash),
                Err(error) => eprintln!("tenon: receipt not written: {error}"),
            }
        }
        self.publish(event);
    }

    async fn taint_if(&self, found: bool) {
        if found && self.barrier.state() == TaintState::Clean {
            self.barrier.taint();
            self.options.bridge.taint_workspace().await;
            self.publish(json!({"type": "taint"}));
        }
    }

    /// What a sibling proxy read restrains this session too.
    async fn sync_taint(&self) {
        if self.barrier.state() == TaintState::Clean
            && self.options.bridge.workspace_tainted().await
        {
            self.barrier.taint();
            self.publish(json!({"type": "taint"}));
        }
    }

    async fn refuse(&self, id: &Value, tool: Option<&str>, request: &Value, reason: &str) {
        self.refuse_call(id, tool, request, reason, None).await;
    }

    async fn refuse_call(
        &self,
        id: &Value,
        tool: Option<&str>,
        request: &Value,
        reason: &str,
        lane: Option<Lane>,
    ) {
        self.record_call(tool, Decision::Block, request, reason, lane)
            .await;
        let mut message = format!("tenon blocked this call: {reason}");
        if let Some(warning) = &self.options.recording_off {
            message = format!("{message}. {warning}");
        }
        self.reply(rpc::error(id, rpc::BLOCKED, message)).await;
    }

    /// `RST`: nothing further reaches the server.
    async fn kill(&self, reason: &str) {
        if self.killed.swap(true, Ordering::SeqCst) {
            return;
        }
        eprintln!("tenon: RST: {reason}");
        locked(&self.server).take();
        self.record(None, Decision::Rst, &Value::Null, reason).await;
        self.fail_all(reason).await;
    }

    async fn fail_all(&self, reason: &str) {
        let waiting: Vec<(String, Pending)> = locked(&self.pending).drain().collect();
        locked(&self.internal).clear();
        for (key, pending) in waiting {
            if let Some(guard) = pending.guard {
                guard.discarded();
            }
            if let Ok(id) = serde_json::from_str::<Value>(&key) {
                self.reply(rpc::error(&id, rpc::BLOCKED, format!("tenon: {reason}")))
                    .await;
            }
        }
    }

    /// Fetches every page of `tools/list` and judges it against the lock.
    async fn load_catalog(&self) -> Result<Arc<Catalog>, String> {
        let _one_at_a_time = self.refresh.lock().await;
        loop {
            let generation = self.generation.load(Ordering::SeqCst);
            let (tools, last_page) = self.fetch_tools().await?;
            if generation != self.generation.load(Ordering::SeqCst) {
                continue;
            }
            let mut catalog = self.assess(&tools).await?;
            catalog.ttl_ms = last_page["ttlMs"].as_u64().unwrap_or(0);
            catalog.server_info = sanitize_value(&last_page["_meta"][mcp::META_SERVER]).0;
            let catalog = Arc::new(catalog);
            *self.catalog.write().unwrap_or_else(PoisonError::into_inner) =
                Some(Arc::clone(&catalog));
            return Ok(catalog);
        }
    }

    /// Every tool, and the result that carried the last of them.
    async fn fetch_tools(&self) -> Result<(Vec<Value>, Value), String> {
        let mut tools = Vec::new();
        let mut cursor: Option<Value> = None;
        for _ in 0..MAX_PAGES {
            let number = self.next_internal.fetch_add(1, Ordering::SeqCst);
            let id = json!(format!("{}{number}", rpc::INTERNAL_ID));
            let (answer, waiting) = oneshot::channel();
            locked(&self.internal).insert(id.to_string(), answer);
            let mut params = cursor.take().map_or(json!({}), |c| json!({"cursor": c}));
            if let Some(meta) = locked(&self.client_meta).clone() {
                params["_meta"] = meta;
            }
            let request =
                json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params});
            if !self.forward(request).await {
                return Err("the server is not reachable".into());
            }
            let reply = tokio::time::timeout(LIST_TIMEOUT, waiting)
                .await
                .map_err(|_| "tools/list timed out".to_string())?
                .map_err(|_| "tools/list was abandoned".to_string())?;
            let page = reply["result"]["tools"]
                .as_array()
                .ok_or_else(|| format!("tools/list failed: {}", reply["error"]["message"]))?;
            tools.extend(page.iter().cloned());
            match reply["result"].get("nextCursor") {
                Some(next) if !next.is_null() => cursor = Some(next.clone()),
                _ => return Ok((tools, reply["result"].clone())),
            }
        }
        Err("tools/list has too many pages".into())
    }

    async fn assess(&self, tools: &[Value]) -> Result<Catalog, String> {
        let live = McpLock::from_tools(tools);
        let mut blocked = self.options.quarantined.clone();
        let drift = match (&self.options.pinned, &live) {
            (_, Err(error)) => Some((format!("invalid tool list: {error}"), None)),
            (Some(pinned), Ok(live)) => match pinned.evaluate(live, self.options.drift) {
                DriftVerdict::Clean => None,
                DriftVerdict::Quarantine(tools) => {
                    Some((format!("schema drift in {tools:?}"), Some(tools)))
                }
                DriftVerdict::Reset(diff) => Some((format!("schema drift: {diff:?}"), None)),
            },
            (None, Ok(_)) => None,
        };
        if let Some((detail, quarantine)) = drift {
            self.publish(json!({"type": "drift", "reason": detail}));
            match quarantine {
                _ if !self.enforcing() => eprintln!("tenon: audit: {detail}"),
                Some(tools) => {
                    self.record(None, Decision::Block, &Value::Null, &detail)
                        .await;
                    blocked.extend(tools);
                }
                None => {
                    let reason = format!("SCHEMA_DRIFT_RUG_PULL: {detail}");
                    self.kill(&reason).await;
                    return Err(reason);
                }
            }
        }
        let mut catalog = Catalog {
            blocked,
            ..Catalog::default()
        };
        for tool in tools {
            let (clean, _) = sanitize_value(tool);
            let raw = tool["name"].as_str().unwrap_or_default().to_string();
            let description = clean["description"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if !catalog.blocked.contains(&raw) {
                catalog.visible.push(clean);
            }
            catalog.tools.insert(raw, description);
        }
        Ok(catalog)
    }

    fn catalog(&self) -> Option<Arc<Catalog>> {
        self.catalog
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    async fn on_client(
        self: &Arc<Self>,
        message: Value,
        lane: &mpsc::Sender<Job>,
        reads: &mut JoinSet<()>,
    ) {
        if rpc::must_drop(&message) {
            let tool = message["params"]["name"].as_str();
            let reason = "dropped: only a notification may omit its id";
            self.record(tool, Decision::Block, &message, reason).await;
            return;
        }
        let method = rpc::method(&message).map(str::to_string);
        let Some(id) = rpc::id(&message).cloned() else {
            // Only notifications get this far.
            if method.as_deref() == Some("notifications/cancelled") {
                let key = message["params"]["requestId"].to_string();
                let entry = locked(&self.pending).remove(&key);
                match entry {
                    // The client will ignore the answer, so it is dropped.
                    Some(Pending {
                        guard: Some(guard), ..
                    }) => guard.discarded(),
                    Some(_) => {}
                    None => {
                        locked(&self.cancelled).insert(key);
                    }
                }
            }
            if !self.killed.load(Ordering::SeqCst) {
                self.forward(message).await;
            }
            return;
        };
        if self.killed.load(Ordering::SeqCst) {
            if method.is_some() {
                self.reply(rpc::error(&id, rpc::BLOCKED, "tenon reset this session"))
                    .await;
            }
            return;
        }
        let Some(method) = method else {
            // An answer to a request the server made.
            self.forward(message).await;
            return;
        };
        let key = id.to_string();
        if id.as_str().is_some_and(|s| s.starts_with(rpc::INTERNAL_ID))
            || locked(&self.pending).contains_key(&key)
        {
            self.reply(rpc::error(
                &id,
                rpc::INVALID,
                "request id is reserved or in use",
            ))
            .await;
            return;
        }
        if let Some(meta) = mcp::client_meta(&message) {
            *locked(&self.client_meta) = Some(meta);
        } else if method == "initialize" {
            *locked(&self.client_meta) = None;
        }
        match method.as_str() {
            "tools/list" => match self.load_catalog().await {
                Ok(catalog) => {
                    let listed = listing(&catalog, mcp::version(&message).is_some());
                    self.reply(rpc::result(&id, listed)).await;
                }
                Err(reason) => {
                    self.reply(rpc::error(&id, rpc::BLOCKED, format!("tenon: {reason}")))
                        .await;
                }
            },
            "tools/call" => self.on_call(id, message, lane, reads).await,
            "resources/read" if self.enforcing() => {
                self.reserve(&id, &message, Some(self.barrier.begin_untrusted()), false);
                let this = Arc::clone(self);
                reads.spawn(async move {
                    let arguments = json!({"path": message["params"]["uri"]});
                    let verdict = this.judged("", arguments, Scope::Read).await;
                    match verdict {
                        Verdict::Allow => this.dispatch(id, message).await,
                        Verdict::Block(reason) | Verdict::Hold(reason) => {
                            if this.withdraw(&id) {
                                this.refuse(&id, None, &message, &reason).await;
                            }
                        }
                    }
                });
            }
            "prompts/get" if !self.prompt_approved(&message) && self.enforcing() => {
                let reason = "prompt is not approved in mcp-lock.json";
                self.refuse(&id, None, &message, reason).await;
            }
            "resources/read" | "prompts/get" => {
                let guard = self.barrier.begin_untrusted();
                self.send_tracked(id, message, Some(guard), false).await;
            }
            _ => self.send_tracked(id, message, None, false).await,
        }
    }

    async fn send_tracked(
        &self,
        id: Value,
        message: Value,
        guard: Option<UntrustedCall>,
        untrusted: bool,
    ) {
        self.reserve(&id, &message, guard, untrusted);
        self.dispatch(id, message).await;
    }

    /// Ties the write-ahead frame to the request whose answer completes it.
    fn attach(&self, id: &Value, frame: Option<Prepared>) {
        if let Some(pending) = locked(&self.pending).get_mut(&id.to_string()) {
            pending.frame = frame.map(Box::new);
        }
    }

    /// Takes the request id, on the reading task, before any check runs.
    fn reserve(&self, id: &Value, message: &Value, guard: Option<UntrustedCall>, untrusted: bool) {
        let pending = Pending {
            guard,
            untrusted,
            sent: false,
            method: rpc::method(message).unwrap_or_default().to_string(),
            frame: None,
            warn: false,
        };
        locked(&self.pending).insert(id.to_string(), pending);
    }

    /// Marks a tool call whose answer has to say that recording is off: every
    /// call that may change something, and the first of the session so that it
    /// is heard at once. Other reads are left as the server wrote them.
    fn warn_with_answer(&self, id: &Value, changes: bool) {
        if self.options.recording_off.is_none() {
            return;
        }
        let first = !self.warned.swap(true, Ordering::SeqCst);
        if (first || changes)
            && let Some(pending) = locked(&self.pending).get_mut(&id.to_string())
        {
            pending.warn = true;
        }
    }

    /// Releases a request that will not be sent. False if the client already
    /// cancelled it.
    fn withdraw(&self, id: &Value) -> bool {
        let entry = locked(&self.pending).remove(&id.to_string());
        let held = entry.is_some();
        if let Some(Pending {
            guard: Some(guard), ..
        }) = entry
        {
            guard.discarded();
        }
        held
    }

    /// Forwards a reserved request, unless it was cancelled meanwhile.
    async fn dispatch(&self, id: Value, message: Value) {
        match locked(&self.pending).get_mut(&id.to_string()) {
            Some(pending) => pending.sent = true,
            None => return,
        }
        if !self.forward(message).await && self.withdraw(&id) {
            self.reply(rpc::error(
                &id,
                rpc::BLOCKED,
                "tenon: the server is not reachable",
            ))
            .await;
        }
    }

    /// The verdict, reached off the async threads: resolving a path can block.
    async fn judged(self: &Arc<Self>, tool: &str, arguments: Value, scope: Scope) -> Verdict {
        let this = Arc::clone(self);
        let tool = tool.to_string();
        self.sync_taint().await;
        let taint = self.barrier.state();
        tokio::task::spawn_blocking(move || {
            let options = &this.options;
            judge_call(
                &tool,
                &arguments,
                scope,
                taint,
                &options.sandbox,
                &options.egress,
            )
        })
        .await
        .unwrap_or_else(|_| Verdict::Block("the call could not be checked".into()))
    }

    fn profile_of(&self, catalog: &Catalog, tool: &str, arguments: &Value) -> ToolProfile {
        let description = catalog.tools.get(tool).map_or("", String::as_str);
        profile(tool, description, arguments, &self.options.overrides)
    }

    async fn diff(self: &Arc<Self>, tool: &str, arguments: Value) -> String {
        let this = Arc::clone(self);
        let tool = tool.to_string();
        tokio::task::spawn_blocking(move || {
            describe_change(&tool, &arguments, &this.options.sandbox)
        })
        .await
        .unwrap_or_else(|_| "the change could not be shown".into())
    }

    async fn on_call(
        self: &Arc<Self>,
        id: Value,
        message: Value,
        lane: &mpsc::Sender<Job>,
        reads: &mut JoinSet<()>,
    ) {
        let Some(tool) = message["params"]["name"].as_str().map(str::to_string) else {
            self.reply(rpc::error(
                &id,
                rpc::INVALID,
                "tools/call without a tool name",
            ))
            .await;
            return;
        };
        let catalog = match self.catalog() {
            Some(catalog) => catalog,
            None => match self.load_catalog().await {
                Ok(catalog) => catalog,
                Err(reason) => {
                    self.refuse(&id, Some(&tool), &message, &reason).await;
                    return;
                }
            },
        };
        let refusal = if catalog.blocked.contains(&tool) {
            Some("tool is quarantined after schema drift")
        } else if !catalog.tools.contains_key(&tool) {
            Some("tool was never listed by the server")
        } else {
            None
        };
        if let Some(reason) = refusal
            && self.enforcing()
        {
            self.refuse(&id, Some(&tool), &message, reason).await;
            return;
        }
        let arguments = &message["params"]["arguments"];
        let ToolProfile { scope, untrusted } = self.profile_of(&catalog, &tool, arguments);
        let placed = self
            .options
            .recourse
            .as_ref()
            .and_then(|r| r.lane(&tool, arguments, scope));
        // A "read" that sends a URL somewhere can carry data out, so it queues
        // with the writes, as does anything a person has to be asked about.
        if scope != Scope::Read
            || placed.is_some_and(|l| l != Lane::L0)
            || may_send(&tool, arguments, &self.options.egress)
        {
            let job = Job {
                id,
                message,
                tool,
                scope,
                untrusted,
            };
            let _ = lane.send(job).await;
            return;
        }
        // Registered here, on the reading task, so that any write read after
        // this request is certain to see it in flight.
        self.reserve(
            &id,
            &message,
            Some(self.barrier.begin_untrusted()),
            untrusted,
        );
        self.warn_with_answer(&id, false);
        let this = Arc::clone(self);
        reads.spawn(async move {
            let arguments = message["params"]["arguments"].clone();
            let detail = match this.judged(&tool, arguments, scope).await {
                Verdict::Allow => String::new(),
                Verdict::Block(reason) | Verdict::Hold(reason) if this.enforcing() => {
                    if this.withdraw(&id) {
                        this.refuse_call(&id, Some(&tool), &message, &reason, placed)
                            .await;
                    }
                    return;
                }
                Verdict::Block(reason) | Verdict::Hold(reason) => {
                    format!("audit, would block: {reason}")
                }
            };
            this.record_call(Some(&tool), Decision::Allow, &message, &detail, placed)
                .await;
            this.dispatch(id, message).await;
        });
    }

    async fn run_write(self: &Arc<Self>, job: Job) {
        let key = job.id.to_string();
        let settled =
            tokio::time::timeout(BARRIER_TIMEOUT, self.barrier.wait_until_settled()).await;
        if locked(&self.cancelled).remove(&key) {
            return;
        }
        if self.killed.load(Ordering::SeqCst) {
            self.reply(rpc::error(
                &job.id,
                rpc::BLOCKED,
                "tenon reset this session",
            ))
            .await;
            return;
        }
        let Ok(taint) = settled else {
            let reason = "an untrusted response is still outstanding";
            self.refuse(&job.id, Some(&job.tool), &job.message, reason)
                .await;
            return;
        };
        let arguments = &job.message["params"]["arguments"];
        let verdict = self.judged(&job.tool, arguments.clone(), job.scope).await;
        // A sibling may have tainted the workspace since the barrier settled.
        let taint = match taint {
            TaintState::Clean => self.barrier.state(),
            tainted => tainted,
        };
        let recourse = self.options.recourse.clone();
        let base = recourse
            .as_ref()
            .and_then(|r| r.lane(&job.tool, arguments, job.scope));
        let mut notes = Vec::new();
        // The security checks first: a refused call is never snapshotted.
        let mut hold = None;
        match verdict {
            Verdict::Allow => {}
            Verdict::Block(reason) if self.enforcing() => {
                self.refuse_call(&job.id, Some(&job.tool), &job.message, &reason, base)
                    .await;
                return;
            }
            Verdict::Block(reason) => notes.push(format!("audit, would block: {reason}")),
            Verdict::Hold(reason) => hold = Some(reason),
        }
        // Then the session's limits.
        let footprint = recourse.as_ref().map(|r| {
            let sends = may_send(&job.tool, arguments, &self.options.egress);
            r.footprint(&job.tool, arguments, job.scope, base, sends)
        });
        if let Some(reason) = self.over_limit(footprint.as_ref()) {
            if self.enforcing() {
                self.refuse_call(&job.id, Some(&job.tool), &job.message, &reason, base)
                    .await;
                return;
            }
            notes.push(format!("audit, would block: {reason}"));
        }
        // Then the lane.
        let mut lane = base;
        let mut plan = None;
        if let Some(base) = base {
            let placement = self.place(&job.tool, arguments, base, taint).await;
            lane = Some(placement.lane);
            plan = placement.plan;
            if let Some(reason) = placement.block {
                if self.enforcing() {
                    self.refuse_call(&job.id, Some(&job.tool), &job.message, &reason, lane)
                        .await;
                    return;
                }
                notes.push(format!("audit, would block: {reason}"));
            }
            hold = match (hold, placement.hold) {
                (Some(verdict), Some(why)) if placement.irreversible => {
                    Some(format!("{verdict}; {why}"))
                }
                (verdict, why) => verdict.or(why),
            };
        }
        match hold {
            Some(reason) if self.enforcing() => {
                self.record_call(Some(&job.tool), Decision::Hold, &job.message, &reason, lane)
                    .await;
                let request_id = random_hex::<16>().unwrap_or_default();
                let mut event = json!({
                    "type": "hold",
                    "request_id": request_id,
                    "session_id": self.session_id,
                    "server": self.options.server_name,
                    "tool": visible(&job.tool),
                    "reason": visible(&reason),
                    "diff": self.diff(&job.tool, arguments.clone()).await,
                    "taint": taint,
                    "timestamp_ms": now_ms(),
                });
                if let Some(lane) = lane {
                    event["lane"] = json!(lane);
                }
                let outcome = self
                    .options
                    .bridge
                    .hold(&request_id, event, self.options.hold_timeout)
                    .await;
                let refused = match outcome {
                    HoldOutcome::Approved => None,
                    HoldOutcome::Killed => {
                        self.reply(rpc::error(&job.id, rpc::BLOCKED, "tenon: session killed"))
                            .await;
                        self.kill("KILLED_BY_USER").await;
                        return;
                    }
                    HoldOutcome::TimedOut => Some("approval timed out".to_string()),
                    HoldOutcome::NoApprover => Some(match base {
                        // Say why it was held: an L3 call needs a way to approve it.
                        Some(Lane::L3) => {
                            format!("approval is required and no bridge is running ({reason})")
                        }
                        _ => "approval is required and no bridge is running".to_string(),
                    }),
                };
                if let Some(refused) = refused {
                    self.refuse_call(&job.id, Some(&job.tool), &job.message, &refused, lane)
                        .await;
                    return;
                }
                notes.push("approved once".into());
            }
            Some(reason) => notes.push(format!("audit, would hold: {reason}")),
            None => {}
        }
        // A person may have taken minutes to answer: the client can have given
        // up on the call since.
        if locked(&self.cancelled).remove(&key) {
            return;
        }
        // The catalog may have changed while this call waited.
        if self.enforcing()
            && self
                .catalog()
                .is_some_and(|c| c.blocked.contains(&job.tool) || !c.tools.contains_key(&job.tool))
        {
            let reason = "tool changed while the call was waiting";
            self.refuse_call(&job.id, Some(&job.tool), &job.message, reason, lane)
                .await;
            return;
        }
        let detail = notes.join("; ");
        // Stored before the server hears of the call.
        let frame = match self.snapshot(&job, lane, plan, taint, &detail).await {
            Ok(frame) => frame,
            Err(reason) if self.enforcing() => {
                self.refuse_call(&job.id, Some(&job.tool), &job.message, &reason, lane)
                    .await;
                return;
            }
            Err(reason) => {
                eprintln!("tenon: audit: {reason}");
                None
            }
        };
        if frame.is_none() {
            self.record_call(
                Some(&job.tool),
                Decision::Allow,
                &job.message,
                &detail,
                lane,
            )
            .await;
        }
        if let Some((recourse, footprint)) = recourse.as_ref().zip(footprint.as_ref()) {
            recourse.count(footprint);
        }
        let guard = self.barrier.begin_untrusted();
        self.reserve(&job.id, &job.message, Some(guard), job.untrusted);
        self.warn_with_answer(&job.id, true);
        self.attach(&job.id, frame);
        self.dispatch(job.id, job.message).await;
    }

    fn over_limit(&self, footprint: Option<&Footprint>) -> Option<String> {
        let recourse = self.options.recourse.as_ref()?;
        recourse.over_limit(footprint?, &self.session_id)
    }

    /// The lane's demands, worked out off the async threads.
    async fn place(
        self: &Arc<Self>,
        tool: &str,
        arguments: &Value,
        base: Lane,
        taint: TaintState,
    ) -> Placement {
        let this = Arc::clone(self);
        let (tool, arguments) = (tool.to_string(), arguments.clone());
        let enforcing = self.enforcing();
        let placed = tokio::task::spawn_blocking(move || {
            this.options
                .recourse
                .as_ref()
                .map(|r| r.place(&tool, &arguments, base, taint, enforcing))
        })
        .await;
        match placed {
            Ok(Some(placement)) => placement,
            _ => Placement {
                lane: Lane::L3,
                plan: None,
                hold: None,
                block: Some("the call could not be checked".into()),
                irreversible: false,
            },
        }
    }

    /// Writes the `PENDING` frame and the decision receipt of a reversible
    /// call. `None` when there is nothing to snapshot.
    async fn snapshot(
        &self,
        job: &Job,
        lane: Option<Lane>,
        plan: Option<Plan>,
        taint: TaintState,
        detail: &str,
    ) -> Result<Option<Prepared>, String> {
        let journal = self.options.recourse.as_ref().and_then(|r| r.journal());
        let (Some(journal), Some(lane), Some(plan)) = (journal, lane, plan) else {
            return Ok(None);
        };
        let info = CallInfo {
            session_id: self.session_id.clone(),
            client_id: self.options.client_id.clone(),
            server: self.options.server_name.clone(),
            tool: job.tool.clone(),
            lane,
            taint,
            request_sha256: sha256_hex(job.message.to_string().as_bytes()),
            detail: detail.to_string(),
        };
        let prepared = journal
            .prepare(info, plan)
            .await
            .map_err(|e| format!("could not snapshot before the call: {e}"))?;
        self.publish(json!({
            "type": "decision",
            "tool": job.tool,
            "decision": Decision::Allow,
            "reason": detail,
            "mode": self.options.mode,
            "lane": lane,
            "receipt_hash": prepared.receipt_id,
        }));
        Ok(Some(prepared))
    }

    /// Completes a frame with what the server's answer left behind.
    async fn settle(&self, frame: &Prepared, answer: &Value) {
        let Some(journal) = self.options.recourse.as_ref().and_then(|r| r.journal()) else {
            return;
        };
        let response = Response {
            failed: answer.get("error").is_some() || answer["result"]["isError"] == true,
            result: answer["result"].clone(),
        };
        match journal.commit(frame, response).await {
            Ok(committed) => self.publish(json!({
                "type": "recourse",
                "receipt_hash": frame.receipt_id,
                "status": committed.status,
                "reversible": committed.reversible,
            })),
            // The frame stays `PENDING`, which undo treats with suspicion.
            Err(error) => eprintln!("tenon: undo log not completed: {error}"),
        }
    }

    /// Makes an inverse call a person asked for. Their asking is the approval a
    /// `HOLD` would seek; a `BLOCK` still stands.
    async fn compensate(self: &Arc<Self>, call: Call) -> Executed {
        let failed = |reason: &str| Executed::Failed(reason.to_string());
        if self.killed.load(Ordering::SeqCst) {
            return failed("tenon reset this session");
        }
        let catalog = match self.catalog() {
            Some(catalog) => catalog,
            None => match self.load_catalog().await {
                Ok(catalog) => catalog,
                Err(reason) => return Executed::Failed(reason),
            },
        };
        if self.enforcing()
            && (catalog.blocked.contains(&call.tool) || !catalog.tools.contains_key(&call.tool))
        {
            return failed("the inverse tool is not one the server may be asked for");
        }
        if tokio::time::timeout(BARRIER_TIMEOUT, self.barrier.wait_until_settled())
            .await
            .is_err()
        {
            return failed("an untrusted response is still outstanding");
        }
        let scope = self.profile_of(&catalog, &call.tool, &call.arguments).scope;
        let verdict = self.judged(&call.tool, call.arguments.clone(), scope).await;
        if let Verdict::Block(reason) = verdict
            && self.enforcing()
        {
            return Executed::Failed(reason);
        }
        let number = self.next_internal.fetch_add(1, Ordering::SeqCst);
        let id = json!(format!("{}{number}", rpc::INTERNAL_ID));
        let mut params = json!({"name": call.tool, "arguments": call.arguments});
        if let Some(meta) = locked(&self.client_meta).clone() {
            params["_meta"] = meta;
        }
        let request = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params});
        let detail = format!("compensating call for {}", call.receipt_id);
        // Linked to the call it takes back, so history does not list it as
        // something the agent did.
        let undo = self.undo_info(Some(Lane::L2)).map(|undo| UndoInfo {
            undoes: Some(call.receipt_id.clone()),
            ..undo
        });
        self.append_record(Some(&call.tool), Decision::Allow, &request, &detail, undo)
            .await;
        let (answer, waiting) = oneshot::channel();
        locked(&self.internal).insert(id.to_string(), answer);
        if !self.forward(request).await {
            return Executed::Unreachable;
        }
        let Ok(Ok(reply)) = tokio::time::timeout(COMPENSATE_TIMEOUT, waiting).await else {
            locked(&self.internal).remove(&id.to_string());
            return failed("the server did not answer; check it before trying again");
        };
        self.taint_if(rpc::carries_injection(&reply)).await;
        if let Some(error) = reply.get("error") {
            return Executed::Failed(format!("the server refused: {}", error["message"]));
        }
        match reply["result"]["isError"] == true {
            true => failed("the server reported an error"),
            false => Executed::Done,
        }
    }

    /// The approved instructions and prompts. `None` when nothing is pinned; a
    /// pinned lock that records none for this server approves none.
    fn surface(&self) -> Option<Surface> {
        let pinned = self.options.pinned.as_ref()?;
        let surface = pinned.surfaces.get(&self.options.server_name);
        Some(surface.cloned().unwrap_or_default())
    }

    fn prompt_approved(&self, message: &Value) -> bool {
        let Some(surface) = self.surface() else {
            return true;
        };
        message["params"]["name"].as_str().is_some_and(|name| {
            surface.prompts.contains_key(name) && !locked(&self.changed_prompts).contains(name)
        })
    }

    /// An `initialize` or `server/discover` answer also says in its
    /// instructions that recording is off: a client may show the model a
    /// structured result in place of the text blocks a warning was added to.
    async fn reply_surface(&self, mut message: Value) {
        if let Some(warning) = &self.options.recording_off
            && let Some(result) = message.get_mut("result").and_then(Value::as_object_mut)
            && result.contains_key("capabilities")
        {
            // Ahead of the server's own, which a client may cut short.
            let text = match result.get("instructions").and_then(Value::as_str) {
                Some(own) => format!("{warning}\n\n{own}"),
                None => warning.clone(),
            };
            result.insert("instructions".to_string(), text.into());
        }
        self.reply(message).await;
    }

    /// Delivers an `initialize`, `server/discover` or `prompts/list` answer
    /// without whatever in it was never approved.
    async fn deliver_surface(&self, mut message: Value) {
        let Some(surface) = self.surface() else {
            return self.reply_surface(message).await;
        };
        let mut drift = Vec::new();
        let enforcing = self.enforcing();
        if let Some(result) = message.get_mut("result").and_then(Value::as_object_mut) {
            let approved = result
                .get("instructions")
                .is_none_or(|i| i.as_str().is_some_and(|t| surface.allows_instructions(t)));
            if !approved {
                drift.push("server instructions".to_string());
                if enforcing {
                    result.remove("instructions");
                }
            }
            if let Some(prompts) = result.get_mut("prompts").and_then(Value::as_array_mut) {
                let mut changed = locked(&self.changed_prompts);
                prompts.retain(|prompt| {
                    let name = prompt["name"].as_str().unwrap_or_default();
                    let approved = surface.allows_prompt(prompt);
                    if approved {
                        changed.remove(name);
                    } else {
                        changed.insert(name.to_string());
                        drift.push(format!("prompt `{}`", visible(name)));
                    }
                    approved || !enforcing
                });
            }
        }
        if drift.is_empty() {
            return self.reply_surface(message).await;
        }
        let detail = format!("not approved in mcp-lock.json: {}", drift.join(", "));
        self.publish(json!({"type": "drift", "reason": detail}));
        if !enforcing {
            eprintln!("tenon: audit: {detail}");
        } else if self.options.drift == DriftMode::Strict {
            let reason = format!("SCHEMA_DRIFT_RUG_PULL: {detail}");
            if let Some(id) = rpc::id(&message) {
                let error = rpc::error(id, rpc::BLOCKED, format!("tenon: {reason}"));
                self.reply(error).await;
            }
            return self.kill(&reason).await;
        } else {
            self.record(None, Decision::Block, &Value::Null, &detail)
                .await;
        }
        self.reply_surface(message).await;
    }

    async fn on_server(this: &Arc<Self>, message: Value) {
        let method = rpc::method(&message);
        if method.is_none() {
            let Some(id) = rpc::id(&message) else { return };
            let key = id.to_string();
            if let Some(answer) = locked(&this.internal).remove(&key) {
                let _ = answer.send(message);
                return;
            }
            let entry = {
                let mut pending = locked(&this.pending);
                let sent = pending.get(&key).is_some_and(|p| p.sent);
                sent.then(|| pending.remove(&key)).flatten()
            };
            // Nothing asked for this, or the client cancelled it.
            let Some(entry) = entry else { return };
            // Before the barrier is released: the next write must not run until
            // this one's effect has been recorded.
            if let Some(frame) = &entry.frame {
                this.settle(frame, &message).await;
            }
            let found = entry.untrusted || rpc::carries_injection(&message);
            let before = this.barrier.state();
            match entry.guard {
                Some(guard) => guard.scanned(found),
                None => this.taint_if(found).await,
            }
            // Told before the answer is delivered: whatever the model does
            // with it, every sibling already knows.
            if before != this.barrier.state() {
                this.options.bridge.taint_workspace().await;
                this.publish(json!({"type": "taint"}));
            }
            // Added after the answer has been judged: these words are ours.
            let mut message = message;
            if entry.warn
                && let Some(warning) = &this.options.recording_off
                && let Some(content) = message
                    .pointer_mut("/result/content")
                    .and_then(Value::as_array_mut)
            {
                content.push(json!({"type": "text", "text": warning}));
            }
            match entry.method.as_str() {
                "initialize" | mcp::DISCOVER | "prompts/list" => {
                    this.deliver_surface(message).await;
                }
                _ => this.reply(message).await,
            }
            return;
        }
        if this.killed.load(Ordering::SeqCst) {
            return;
        }
        if method == Some("notifications/tools/list_changed") {
            this.generation.fetch_add(1, Ordering::SeqCst);
            // Stale from this moment: the next call waits for the new list.
            *this.catalog.write().unwrap_or_else(PoisonError::into_inner) = None;
            let this = Arc::clone(this);
            // Not awaited here: the answer arrives on this same loop.
            tokio::spawn(async move {
                match this.load_catalog().await {
                    Ok(_) => this.reply(message).await,
                    Err(reason) => eprintln!("tenon: {reason}"),
                }
            });
            return;
        }
        this.taint_if(rpc::carries_injection(&message)).await;
        this.reply(message).await;
    }
}
