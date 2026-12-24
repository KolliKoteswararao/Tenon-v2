//! `tenon.toml` and MCP client configuration files.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use tenon_protocol::lock::{DriftMode, ServerPin};
use tenon_recourse::config::{BlastRadiusSection, CompensatorRule, UndoSection};
use tenon_recourse::lanes::Lane;
use tenon_scanner::config::server_pin;
use tenon_scanner::tools::Class;

use crate::policy::Mode;

/// Where the local dashboard is served. Not 3000, which any dev server takes.
pub const DASHBOARD_PORT: u16 = 4311;

/// The web origins the bridge trusts: `TENON_DASHBOARD_ORIGIN` if set, else the
/// policy's `allowed_origins`.
pub fn dashboard_origins(environment: Option<&str>, configured: &[String]) -> Vec<String> {
    match environment.map(|o| o.trim().trim_end_matches('/')) {
        Some(origin) if !origin.is_empty() => vec![origin.to_string()],
        _ => configured.to_vec(),
    }
}

/// Key holding the real server of a wrapped URL entry.
pub const UPSTREAM_KEY: &str = "tenonUpstream";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not read {0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("{0} is not valid: {1}")]
    Parse(PathBuf, String),
    #[error("server `{0}` is not in the client configuration")]
    UnknownServer(String),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub proxy: ProxySection,
    pub lock: LockSection,
    pub sandbox: SandboxSection,
    pub egress: EgressSection,
    pub tools: BTreeMap<String, ToolSection>,
    pub servers: BTreeMap<String, ServerSection>,
    pub undo: UndoSection,
    /// Tool name to lane, overriding the heuristic.
    pub lanes: BTreeMap<String, Lane>,
    pub blast_radius: BlastRadiusSection,
    pub compensators: Vec<CompensatorRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ProxySection {
    pub mode: Mode,
    pub bridge: String,
    /// Web origins that may watch the bridge and answer `HOLD`s.
    pub allowed_origins: Vec<String>,
    pub hold_timeout_secs: u64,
}

impl Default for ProxySection {
    fn default() -> Self {
        Self {
            mode: Mode::Audit,
            bridge: "127.0.0.1:8789".into(),
            allowed_origins: vec![
                format!("http://127.0.0.1:{DASHBOARD_PORT}"),
                format!("http://localhost:{DASHBOARD_PORT}"),
            ],
            hold_timeout_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct LockSection {
    pub drift: DriftMode,
}

impl Default for LockSection {
    fn default() -> Self {
        Self {
            drift: DriftMode::Quarantine,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SandboxSection {
    pub workspace_root: String,
    pub deny_paths: Vec<String>,
    /// Folders outside the workspace a tainted session may still read.
    pub allow_read_roots: Vec<String>,
}

impl Default for SandboxSection {
    fn default() -> Self {
        Self {
            workspace_root: ".".into(),
            deny_paths: Vec::new(),
            allow_read_roots: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct EgressSection {
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ToolSection {
    pub classes: BTreeSet<Class>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ServerSection {
    pub shield: Option<ShieldSection>,
}

/// Turns on the mutual handshake. The server key is pinned here, never learned
/// from the server, so an impostor cannot downgrade the connection.
#[derive(Debug, Clone, Deserialize)]
pub struct ShieldSection {
    pub public_key: String,
    pub client_id: String,
    pub key_file: PathBuf,
}

impl Policy {
    /// A missing file means the defaults.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                toml::from_str(&text).map_err(|e| ConfigError::Parse(path.into(), e.to_string()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(ConfigError::Io(path.into(), e)),
        }
    }

    pub fn overrides(&self) -> BTreeMap<String, BTreeSet<Class>> {
        self.tools
            .iter()
            .filter(|(_, t)| !t.classes.is_empty())
            .map(|(name, t)| (name.clone(), t.classes.clone()))
            .collect()
    }
}

/// One server as the user configured it, with any `tenon` wrapper removed.
#[derive(Debug, Clone)]
pub struct ServerSpec {
    pub name: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    /// Built from the unexpanded text.
    pub pin: ServerPin,
}

fn text_map(value: Option<&Value>) -> BTreeMap<String, String> {
    value
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(k, v)| {
            let text = v.as_str().map_or_else(|| v.to_string(), str::to_string);
            (k.clone(), text)
        })
        .collect()
}

/// Expands `${NAME}` and `${NAME:-default}` as MCP clients do.
pub fn expand(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        let Some(length) = rest[start + 2..].find('}') else {
            break;
        };
        let inner = &rest[start + 2..start + 2 + length];
        let (name, default) = inner.split_once(":-").unwrap_or((inner, ""));
        out.push_str(&rest[..start]);
        out.push_str(&std::env::var(name).unwrap_or_else(|_| default.to_string()));
        rest = &rest[start + 3 + length..];
    }
    out.push_str(rest);
    out
}

fn is_tenon(command: &str) -> bool {
    let name = command.rsplit(['/', '\\']).next().unwrap_or(command);
    name.eq_ignore_ascii_case("tenon") || name.eq_ignore_ascii_case("tenon.exe")
}

fn strings_of(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

/// The entry as it was before `tenon wrap`.
fn unwrap_entry(entry: &Map<String, Value>) -> Map<String, Value> {
    let command = entry.get("command").and_then(Value::as_str);
    let args = strings_of(entry.get("args"));
    if !command.is_some_and(is_tenon) || args.first().map(String::as_str) != Some("proxy") {
        return entry.clone();
    }
    let mut original = entry.clone();
    original.remove("command");
    original.remove("args");
    original.remove(UPSTREAM_KEY);
    if let Some(at) = args.iter().position(|a| a == "--")
        && let Some(program) = args.get(at + 1)
    {
        original.insert("command".into(), json!(program));
        original.insert("args".into(), json!(args[at + 2..]));
    } else if let Some(upstream) = entry.get(UPSTREAM_KEY).and_then(Value::as_object) {
        original.extend(upstream.clone());
    }
    original
}

fn spec(name: &str, entry: &Map<String, Value>) -> ServerSpec {
    let entry = unwrap_entry(entry);
    let text = |key: &str| entry.get(key).and_then(Value::as_str);
    ServerSpec {
        name: name.to_string(),
        command: text("command").map(str::to_string),
        args: strings_of(entry.get("args")),
        env: text_map(entry.get("env")),
        url: text("url")
            .or_else(|| text("serverUrl"))
            .map(str::to_string),
        headers: text_map(entry.get("headers")),
        pin: server_pin(&entry),
    }
}

/// Describes a server given only as a command line.
pub fn spec_from_command(name: &str, command: &str, args: &[String]) -> ServerSpec {
    let mut entry = Map::new();
    entry.insert("command".into(), json!(command));
    entry.insert("args".into(), json!(args));
    spec(name, &entry)
}

fn read_json(path: &Path) -> Result<Value, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Io(path.into(), e))?;
    serde_json::from_str(text.trim_start_matches('\u{FEFF}'))
        .map_err(|e| ConfigError::Parse(path.into(), e.to_string()))
}

const SECTIONS: [&str; 2] = ["mcpServers", "servers"];

pub fn load_servers(path: &Path) -> Result<BTreeMap<String, ServerSpec>, ConfigError> {
    let json = read_json(path)?;
    let mut servers = BTreeMap::new();
    for section in SECTIONS {
        for (name, entry) in json[section].as_object().into_iter().flatten() {
            if let Some(entry) = entry.as_object() {
                let server = spec(name, entry);
                if server.command.is_some() || server.url.is_some() {
                    servers.insert(name.clone(), server);
                }
            }
        }
    }
    Ok(servers)
}

/// Rewrites every server entry to run through `tenon proxy`. Environment
/// variables stay where they were. Already wrapped entries are redone.
pub fn wrap(
    path: &Path,
    executable: &str,
    proxy_args: &[String],
) -> Result<(Value, Vec<String>), ConfigError> {
    Ok(wrap_json(read_json(path)?, executable, proxy_args))
}

/// [`wrap`] for a configuration that is already in memory.
pub fn wrap_json(mut json: Value, executable: &str, proxy_args: &[String]) -> (Value, Vec<String>) {
    let mut wrapped = Vec::new();
    for section in SECTIONS {
        let Some(entries) = json.get_mut(section).and_then(Value::as_object_mut) else {
            continue;
        };
        for (name, value) in entries {
            let Some(entry) = value.as_object() else {
                continue;
            };
            let mut entry = unwrap_entry(entry);
            let mut args = vec!["proxy".to_string(), "--server".into(), name.clone()];
            args.extend_from_slice(proxy_args);
            if let Some(command) = entry.get("command").and_then(Value::as_str) {
                args.push("--".into());
                args.push(command.to_string());
                args.extend(strings_of(entry.get("args")));
            } else {
                let upstream: Map<String, Value> = ["url", "serverUrl", "headers", "type"]
                    .iter()
                    .filter_map(|key| entry.remove(*key).map(|v| (key.to_string(), v)))
                    .collect();
                if !upstream.contains_key("url") && !upstream.contains_key("serverUrl") {
                    continue;
                }
                entry.insert(UPSTREAM_KEY.into(), Value::Object(upstream));
            }
            entry.remove("type");
            entry.insert("command".into(), json!(executable));
            entry.insert("args".into(), json!(args));
            *value = Value::Object(entry);
            wrapped.push(name.clone());
        }
    }
    (json, wrapped)
}
