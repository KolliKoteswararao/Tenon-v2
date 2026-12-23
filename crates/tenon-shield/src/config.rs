//! `shield.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tenon_protocol::lock::DriftMode;
use tenon_protocol::store::Scope;
use tenon_proxy::Mode;
use tenon_proxy::config::ToolSection;

use crate::sql::Dialect;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShieldConfig {
    pub listen: String,
    /// The real MCP server's Streamable HTTP endpoint.
    pub upstream: String,
    /// Sent to the upstream only; `${VAR}` is expanded.
    pub upstream_headers: BTreeMap<String, String>,
    /// Content policy. The handshake is mandatory in both modes.
    pub mode: Mode,
    pub drift: DriftMode,
    pub key_file: PathBuf,
    /// An approved `mcp-lock.json` to hold the upstream to.
    pub lock_file: Option<PathBuf>,
    pub receipts: PathBuf,
    pub guard: Guard,
    pub sql: Option<SqlSection>,
    pub quota: Quota,
    pub session: SessionLimits,
    pub tools: BTreeMap<String, ToolSection>,
    pub clients: BTreeMap<String, Client>,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8790".into(),
            upstream: "http://127.0.0.1:3000/mcp".into(),
            upstream_headers: BTreeMap::new(),
            mode: Mode::Enforce,
            drift: DriftMode::Quarantine,
            key_file: ".tenon/shield.key".into(),
            lock_file: None,
            receipts: ".tenon/shield-receipts.db".into(),
            guard: Guard::default(),
            sql: None,
            quota: Quota::default(),
            session: SessionLimits::default(),
            tools: BTreeMap::new(),
            clients: BTreeMap::new(),
        }
    }
}

impl ShieldConfig {
    /// Reads `shield.toml`. Relative paths in it are relative to its folder.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut config: Self =
            toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(folder) = path.parent() {
            config.key_file = folder.join(&config.key_file);
            config.receipts = folder.join(&config.receipts);
            config.lock_file = config.lock_file.map(|file| folder.join(file));
        }
        Ok(config)
    }
}

/// How long a handshake stays good. An expired client must handshake again.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionLimits {
    pub idle_timeout_secs: u64,
    pub max_lifetime_secs: u64,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 30 * 60,
            max_lifetime_secs: 2 * 60 * 60,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Guard {
    /// `Host` values accepted besides the loopback forms of the listen port.
    pub allowed_hosts: Vec<String>,
    /// Web origins accepted when a browser sends one.
    pub allowed_origins: Vec<String>,
    /// Empty means all four.
    pub scopes: BTreeSet<Scope>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SqlSection {
    pub dialect: Dialect,
    #[serde(default = "yes")]
    pub read_only: bool,
    /// Argument names that carry SQL.
    #[serde(default = "sql_arguments")]
    pub arguments: Vec<String>,
    /// Tools whose job is to run SQL. Only these can be treated as reads, and
    /// every string argument they take is checked.
    #[serde(default)]
    pub tools: BTreeSet<String>,
}

fn yes() -> bool {
    true
}

fn sql_arguments() -> Vec<String> {
    ["sql", "query", "statement"].map(str::to_string).to_vec()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Quota {
    pub read_per_minute: u32,
    pub write_per_minute: u32,
}

impl Default for Quota {
    fn default() -> Self {
        Self {
            read_per_minute: 120,
            write_per_minute: 10,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub public_key: String,
    /// Rotated-out keys still accepted for a while.
    #[serde(default)]
    pub previous: Vec<PreviousKey>,
    #[serde(default)]
    pub revoked: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviousKey {
    pub public_key: String,
    pub accept_until_ms: u64,
}
