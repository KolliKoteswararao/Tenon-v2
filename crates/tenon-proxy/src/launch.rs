//! Turns files on disk into a running gateway, and captures new pins.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tenon_protocol::crypto::PublicKey;
use tenon_protocol::lock::{DriftMode, LockDiff, McpLock, Surface, ToolsStatus};
use tenon_protocol::receipt::ReceiptLog;

use crate::bridge::Bridge;
use crate::config::{
    Policy, ServerSpec, dashboard_origins, expand, load_servers, spec_from_command,
};
use crate::engine::{Engine, Options};
use crate::keys;
use crate::mcp;
use crate::paths::Sandbox;
use crate::policy::Mode;
use crate::recourse::Recourse;
use crate::rpc;
use crate::transport::{self, Link, ShieldIdentity};

const CAPTURE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long `server/discover` may go unanswered before `initialize` is tried
/// as well: some older servers ignore what arrives before it.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const CLOSED: &str = "the server closed the connection";

#[derive(Debug, Clone)]
pub struct LaunchArgs {
    pub server: Option<String>,
    /// The command after `--`, when the server is a child process.
    pub command: Vec<String>,
    pub config: Option<PathBuf>,
    pub lock: PathBuf,
    pub policy: PathBuf,
    pub mode: Option<Mode>,
    /// `off`, or an address overriding `tenon.toml`.
    pub bridge: Option<String>,
}

fn directory(file: &Path) -> PathBuf {
    match file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// The server to run, described by what will actually be executed.
fn server_spec(args: &LaunchArgs) -> Result<ServerSpec, String> {
    let name = args.server.clone().unwrap_or_else(|| "server".into());
    let configured = match &args.config {
        Some(path) => Some(
            load_servers(path)
                .map_err(|e| e.to_string())?
                .remove(&name)
                .ok_or_else(|| format!("server `{name}` is not in {}", path.display()))?,
        ),
        None => None,
    };
    let Some((program, rest)) = args.command.split_first() else {
        return configured.ok_or_else(|| "give a command after `--`, or --config".into());
    };
    let given = spec_from_command(&name, program, rest);
    Ok(match configured {
        Some(mut spec) => {
            spec.pin.command = given.pin.command;
            spec.pin.args = given.pin.args;
            spec.command = given.command;
            spec.args = given.args;
            spec
        }
        None => given,
    })
}

/// Why enforce mode must not start this server.
fn refusal(lock: Option<&McpLock>, spec: &ServerSpec) -> Option<String> {
    let Some(lock) = lock else {
        return Some(
            "there is no mcp-lock.json. Run `tenon lock` to pin this server's tools, then restart"
                .into(),
        );
    };
    if lock.tools_status == Some(ToolsStatus::PendingLiveCapture) {
        return Some("mcp-lock.json has tools_status \"pending_live_capture\": no tool has been approved yet. Run `tenon lock` to capture them, review the file, then restart".into());
    }
    let drift = lock.server_drift(&spec.name, &spec.pin);
    (!drift.is_empty()).then(|| {
        format!(
            "SERVER_DRIFT for `{}`: {} differs from mcp-lock.json. The server was not started. Review with `tenon diff`, and run `tenon lock` only if the change is yours",
            spec.name,
            drift.join(", ")
        )
    })
}

fn identity(
    policy: &Policy,
    policy_dir: &Path,
    server: &str,
) -> Result<Option<ShieldIdentity>, String> {
    let Some(shield) = policy.servers.get(server).and_then(|s| s.shield.as_ref()) else {
        return Ok(None);
    };
    Ok(Some(ShieldIdentity {
        client_id: shield.client_id.clone(),
        keypair: keys::load(&policy_dir.join(&shield.key_file))?,
        server_key: PublicKey::from_hex(&shield.public_key).map_err(|e| e.to_string())?,
    }))
}

async fn bridge(policy: &Policy, choice: Option<&str>, state: &Path) -> Arc<Bridge> {
    let address = choice.unwrap_or(&policy.proxy.bridge);
    if address == "off" {
        return Bridge::disabled();
    }
    let started = match address.parse() {
        Ok(address) => {
            let environment = std::env::var("TENON_DASHBOARD_ORIGIN").ok();
            let origins = dashboard_origins(environment.as_deref(), &policy.proxy.allowed_origins);
            Bridge::start(address, origins, &state.join("bridge.token"))
                .await
                .map_err(|e| e.to_string())
        }
        Err(_) => Err("not an IP:port".into()),
    };
    started.unwrap_or_else(|error| {
        eprintln!("tenon: no live bridge on {address} ({error}); HOLD calls will be refused");
        Bridge::disabled()
    })
}

fn sandbox_for(policy: &Policy, policy_dir: &Path) -> Result<Sandbox, String> {
    let root = policy_dir.join(&policy.sandbox.workspace_root);
    let sandbox = Sandbox::new(&root, &policy.sandbox.deny_paths)
        .map_err(|e| format!("workspace root {}: {e}", root.display()))?;
    let read_roots: Vec<PathBuf> = policy
        .sandbox
        .allow_read_roots
        .iter()
        .map(|r| match r.starts_with('~') {
            true => PathBuf::from(r),
            false => policy_dir.join(r),
        })
        .collect();
    Ok(sandbox.with_read_roots(&read_roots))
}

/// What a command run beside the proxy needs: the same policy, state folder and
/// sandbox the proxy of this `tenon.toml` uses.
pub struct Workspace {
    pub policy: Policy,
    pub state: PathBuf,
    pub sandbox: Sandbox,
}

impl Workspace {
    pub fn open(policy_file: &Path) -> Result<Self, String> {
        let policy = Policy::load(policy_file).map_err(|e| e.to_string())?;
        let policy_dir = directory(policy_file);
        Ok(Self {
            sandbox: sandbox_for(&policy, &policy_dir)?,
            state: policy_dir.join(".tenon"),
            policy,
        })
    }
}

pub async fn launch(args: LaunchArgs) -> Result<Engine, String> {
    let policy = Policy::load(&args.policy).map_err(|e| e.to_string())?;
    let policy_dir = directory(&args.policy);
    let mode = args.mode.unwrap_or(policy.proxy.mode);
    let spec = server_spec(&args)?;

    let lock = match McpLock::load(&args.lock) {
        Ok(lock) => Some(lock),
        Err(tenon_protocol::lock::LockError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            None
        }
        Err(error) if mode == Mode::Enforce => {
            return Ok(Engine::refusing(format!(
                "mcp-lock.json is unusable: {error}"
            )));
        }
        Err(error) => {
            eprintln!("tenon: audit: ignoring mcp-lock.json: {error}");
            None
        }
    };
    // Judged before anything is launched: a poisoned `NODE_OPTIONS` runs on spawn.
    if let Some(reason) = refusal(lock.as_ref(), &spec) {
        match mode {
            Mode::Enforce => return Ok(Engine::refusing(reason)),
            Mode::Audit => eprintln!("tenon: audit: {reason}"),
        }
    }
    let pinned = lock
        .as_ref()
        .filter(|l| l.tools_status != Some(ToolsStatus::PendingLiveCapture))
        .map(|l| l.for_server(&spec.name));

    let mut quarantined = BTreeSet::new();
    let mut client_id = "tenon-proxy".to_string();
    let link: Link = if let Some(identity) = identity(&policy, &policy_dir, &spec.name)? {
        client_id = identity.client_id.clone();
        let expected = match &pinned {
            Some(pinned) => pinned.clone(),
            None => McpLock::from_tools(&[]).map_err(|e| e.to_string())?,
        };
        match transport::shielded(&spec, identity, expected, policy.lock.drift, mode).await {
            Ok(shielded) => {
                quarantined = shielded.session.quarantined;
                shielded.link
            }
            Err(error) => return Ok(Engine::refusing(error.to_string())),
        }
    } else if spec.command.is_some() {
        transport::stdio(&spec).map_err(|e| e.to_string())?
    } else {
        transport::http(&spec).map_err(|e| e.to_string())?
    };

    let sandbox = sandbox_for(&policy, &policy_dir)?;
    let state = policy_dir.join(".tenon");
    let receipts = keys::load_or_create(&state.join("receipts.key")).and_then(|key| {
        ReceiptLog::open(&state.join("receipts.db"), key).map_err(|e| e.to_string())
    });
    let mut recording_off = None;
    let receipts = match receipts {
        // The writer lives as long as a sender does.
        Ok(log) => Some(log.sender()),
        Err(error) => {
            eprintln!("tenon: receipts are off: {error}");
            recording_off = Some(warning(
                "recording is off for this session: calls are not logged, and `tenon undo` cannot take back changes made now",
                &error,
            ));
            None
        }
    };
    // Snapshots are of this machine's files, so a remote server has none.
    let local_files = spec.command.is_some()
        || spec
            .url
            .as_deref()
            .is_some_and(|u| is_loopback_url(&expand(u)));
    let recourse = Recourse::open(
        &policy,
        &state,
        &sandbox,
        receipts.clone(),
        &spec.name,
        local_files,
    )
    .await
    .map(Arc::new);
    // A remote server has no undo to lose.
    if let Some(error) = recourse.as_ref().and_then(|r| r.undo_failure())
        && local_files
    {
        recording_off = Some(warning(
            "undo is off for this session: `tenon undo` cannot take back changes made now",
            error,
        ));
    }
    let options = Options {
        server_name: spec.name.clone(),
        client_id,
        mode,
        drift: policy.lock.drift,
        sandbox,
        egress: policy
            .egress
            .allow
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect(),
        overrides: policy.overrides(),
        pinned,
        quarantined,
        bridge: bridge(&policy, args.bridge.as_deref(), &state).await,
        receipts,
        hold_timeout: Duration::from_secs(policy.proxy.hold_timeout_secs),
        recourse,
        recording_off,
    };
    Ok(Engine::start(options, link))
}

/// What the agent is told when its calls cannot be recorded. It is the only
/// thing the person at the other end will see: stderr is rarely shown.
fn warning(what: &str, cause: &str) -> String {
    format!(
        "Tenon warning: {what}. Cause: {cause}. Restarting the agent tries again. Tell the user this in your answer."
    )
}

fn is_loopback_url(url: &str) -> bool {
    url::Url::parse(url)
        .is_ok_and(|url| matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")))
}

async fn post(link: &mut Link, message: Value) -> Result<(), String> {
    link.to_server
        .send(message)
        .await
        .map_err(|_| "the server exited".to_string())
}

fn internal_id(label: impl std::fmt::Display) -> Value {
    json!(format!("{}{label}", rpc::INTERNAL_ID))
}

/// The next answer to any of `ids`.
async fn answer_to(link: &mut Link, ids: &[&Value]) -> Result<Value, String> {
    while let Some(message) = link.from_server.recv().await {
        if message.get("method").is_none() && ids.iter().any(|id| message.get("id") == Some(*id)) {
            return Ok(message);
        }
    }
    Err(CLOSED.to_string())
}

/// Sends a request on a bare link and waits for its result.
async fn call(
    link: &mut Link,
    number: usize,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let id = internal_id(number);
    let request = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    post(link, request).await?;
    let answer = tokio::time::timeout(CAPTURE_TIMEOUT, answer_to(link, &[&id]))
        .await
        .map_err(|_| format!("{method} timed out"))??;
    match answer.get("error") {
        Some(error) => Err(format!("{method} failed: {error}")),
        None => Ok(answer["result"].clone()),
    }
}

/// Every page of a list method. `meta` is empty for an older server.
async fn pages(
    link: &mut Link,
    method: &str,
    field: &str,
    meta: Option<&Value>,
) -> Result<Vec<Value>, String> {
    let mut items = Vec::new();
    let mut cursor: Option<Value> = None;
    for page in 1..=100 {
        let mut params = cursor.take().map_or(json!({}), |c| json!({"cursor": c}));
        if let Some(meta) = meta {
            params["_meta"] = meta.clone();
        }
        let result = call(link, page, method, params).await?;
        items.extend(result[field].as_array().cloned().unwrap_or_default());
        match result.get("nextCursor") {
            Some(next) if !next.is_null() => cursor = Some(next.clone()),
            _ => return Ok(items),
        }
    }
    Err(format!("{method} has too many pages"))
}

/// What opening a connection learnt: the server's description of itself, and
/// for a stateless server the `_meta` every further request must carry.
struct Opened {
    greeting: Value,
    meta: Option<Value>,
}

/// Asks with `server/discover` first, as the specification says, and falls back
/// to `initialize`. `probe` is off for a server that cannot survive the asking.
async fn open(link: &mut Link, probe: bool) -> Result<Opened, String> {
    let client = json!({"name": "tenon-lock", "version": env!("CARGO_PKG_VERSION")});
    let meta = json!({mcp::META_VERSION: mcp::STATELESS, mcp::META_CAPABILITIES: {},
        mcp::META_CLIENT: client});
    let discover = internal_id("discover");
    let initialize = internal_id(0);
    let stateless = |reply: &Value| Opened {
        greeting: reply["result"].clone(),
        meta: Some(meta.clone()),
    };
    let mut probing = false;
    if probe {
        let request = json!({"jsonrpc": "2.0", "id": discover, "method": mcp::DISCOVER,
            "params": {"_meta": meta}});
        post(link, request).await?;
        match tokio::time::timeout(PROBE_TIMEOUT, answer_to(link, &[&discover])).await {
            Ok(reply) => {
                let reply = reply?;
                if mcp::discovered(&reply) {
                    return Ok(stateless(&reply));
                }
                if mcp::modern_error(&reply) {
                    return Err(format!("server/discover failed: {}", reply["error"]));
                }
            }
            Err(_) => probing = true,
        }
    }
    let hello = json!({"jsonrpc": "2.0", "id": initialize, "method": "initialize", "params":
        {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client}});
    post(link, hello).await?;
    let settle = async {
        let mut refused = None;
        loop {
            let reply = answer_to(link, &[&initialize, &discover]).await?;
            if reply["id"] == discover {
                // A slow stateless server answering after all.
                if mcp::discovered(&reply) {
                    return Ok(stateless(&reply));
                }
                probing = false;
            } else if let Some(error) = reply.get("error") {
                refused = Some(format!("initialize failed: {error}"));
            } else {
                post(
                    link,
                    json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                )
                .await?;
                return Ok(Opened {
                    greeting: reply["result"].clone(),
                    meta: None,
                });
            }
            if !probing && let Some(refused) = refused.take() {
                return Err(refused);
            }
        }
    };
    tokio::time::timeout(CAPTURE_TIMEOUT, settle)
        .await
        .map_err(|_| "initialize timed out".to_string())?
}

/// Greets a server and reads what it would put in front of the model. Tools are
/// read only when `tools` is set.
async fn greet(link: &mut Link, tools: bool, probe: bool) -> Result<(Vec<Value>, Surface), String> {
    let Opened { greeting, meta } = open(link, probe).await?;
    let meta = meta.as_ref();
    let tools = match tools {
        true => pages(link, "tools/list", "tools", meta).await?,
        false => Vec::new(),
    };
    let prompts = match greeting["capabilities"].get("prompts") {
        Some(_) => pages(link, "prompts/list", "prompts", meta).await?,
        None => Vec::new(),
    };
    let surface = Surface::new(greeting["instructions"].as_str(), &prompts);
    Ok((tools, surface.map_err(|e| e.to_string())?))
}

/// What one server says now. A shield vouches for its tool map itself.
async fn live(
    spec: &ServerSpec,
    policy: &Policy,
    policy_dir: &Path,
    name: &str,
) -> Result<(McpLock, Surface), String> {
    let text = |e: transport::TransportError| e.to_string();
    if let Some(shield) = identity(policy, policy_dir, name)? {
        let tools = transport::shield_tools(spec, &shield).await.map_err(text)?;
        let empty = McpLock::from_tools(&[]).map_err(|e| e.to_string())?;
        let mut session =
            transport::shielded(spec, shield, empty, DriftMode::Quarantine, Mode::Audit)
                .await
                .map_err(text)?;
        let (_, surface) = greet(&mut session.link, false, true).await?;
        return Ok((tools, surface));
    }
    let connect = || {
        if spec.command.is_some() {
            transport::stdio(spec)
        } else {
            transport::http(spec)
        }
        .map_err(text)
    };
    let mut link = connect()?;
    let (tools, surface) = match greet(&mut link, true, true).await {
        // An older server that exits on an unknown first request: start it
        // again and greet it the only way it knows.
        Err(error) if error.contains(CLOSED) || error.contains("the server exited") => {
            link = connect()?;
            greet(&mut link, true, false).await?
        }
        greeted => greeted?,
    };
    Ok((
        McpLock::from_tools(&tools).map_err(|e| e.to_string())?,
        surface,
    ))
}

/// Connects to every configured server and pins what it says now. Any failure
/// fails the whole capture, so a lock is never half true.
pub async fn capture(config: &Path, policy: &Path) -> Result<McpLock, String> {
    let policy_dir = directory(policy);
    let policy = Policy::load(policy).map_err(|e| e.to_string())?;
    let servers = load_servers(config).map_err(|e| e.to_string())?;
    if servers.is_empty() {
        return Err(format!("{} configures no servers", config.display()));
    }
    let mut lock = McpLock::from_tools(&[]).map_err(|e| e.to_string())?;
    for (name, spec) in servers {
        let (live, surface) = live(&spec, &policy, &policy_dir, &name)
            .await
            .map_err(|e| format!("server `{name}`: {e}"))?;
        if surface != Surface::default() {
            lock.surfaces.insert(name.clone(), surface);
        }
        for (tool, hash) in &live.tools {
            lock.tools
                .entry(tool.clone())
                .or_insert_with(|| hash.clone());
        }
        let mut pin = spec.pin;
        pin.tools = Some(live.tools);
        lock.servers.insert(name, pin);
    }
    lock.tools_status = Some(ToolsStatus::Pinned);
    Ok(lock)
}

#[derive(Debug, Default)]
pub struct ServerDiff {
    pub launch: Vec<String>,
    pub tools: LockDiff,
    /// Changes to instructions and prompts, in words.
    pub surface: Vec<String>,
}

/// What `tenon lock` would change, per server. Servers with no difference are
/// left out. A server whose launch drifted is not started.
pub async fn diff(
    lock: &McpLock,
    config: &Path,
    policy: &Path,
) -> Result<BTreeMap<String, ServerDiff>, String> {
    let policy_dir = directory(policy);
    let policy = Policy::load(policy).map_err(|e| e.to_string())?;
    let mut found = BTreeMap::new();
    for (name, spec) in load_servers(config).map_err(|e| e.to_string())? {
        let mut difference = ServerDiff {
            launch: lock.server_drift(&name, &spec.pin),
            ..ServerDiff::default()
        };
        if difference.launch.is_empty() {
            let (live, surface) = live(&spec, &policy, &policy_dir, &name)
                .await
                .map_err(|e| format!("server `{name}`: {e}"))?;
            difference.tools = lock.for_server(&name).diff(&live);
            let pinned = lock.surfaces.get(&name).cloned().unwrap_or_default();
            difference.surface = pinned.diff(&surface);
        }
        if !difference.launch.is_empty()
            || !difference.tools.is_empty()
            || !difference.surface.is_empty()
        {
            found.insert(name, difference);
        }
    }
    Ok(found)
}
