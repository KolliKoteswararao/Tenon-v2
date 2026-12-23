//! `mcp-lock.json`: one canonical SHA-256 per tool, plus per-field hashes so a
//! drift report can say *what* changed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{sha256_hex, to_canonical_string};

pub const LOCKFILE_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("tool entry {0} is not an object with a non-empty string `name`")]
    InvalidTool(usize),
    #[error("tool `{0}` is declared more than once (shadowing)")]
    DuplicateTool(String),
    #[error("prompt entry {0} has no unique string `name`")]
    InvalidPrompt(usize),
    #[error("unsupported lockfile version {0}")]
    UnsupportedVersion(u32),
    #[error("lockfile I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("lockfile JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolLock {
    /// Hash of the whole tool definition as the server sent it.
    pub hash: String,
    /// Hash of each top-level field of the definition.
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpLock {
    #[serde(rename = "lockfileVersion")]
    pub version: u32,
    pub tools: BTreeMap<String, ToolLock>,
    /// Set when the lock was written without seeing `tools/list`. Such a lock
    /// approves no tool: every live tool counts as added.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_status: Option<ToolsStatus>,
    /// How each configured server is launched or reached.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub servers: BTreeMap<String, ServerPin>,
    /// Per server, the other text it puts in front of the model.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub surfaces: BTreeMap<String, Surface>,
}

/// Approved `instructions` and prompt definitions, as hashes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Surface {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prompts: BTreeMap<String, String>,
}

impl Surface {
    pub fn new(instructions: Option<&str>, prompts: &[Value]) -> Result<Self, LockError> {
        let mut pinned = BTreeMap::new();
        for (index, prompt) in prompts.iter().enumerate() {
            let name = prompt["name"]
                .as_str()
                .ok_or(LockError::InvalidPrompt(index))?;
            let hash = sha256_hex(to_canonical_string(prompt)?.as_bytes());
            if pinned.insert(name.to_string(), hash).is_some() {
                return Err(LockError::InvalidPrompt(index));
            }
        }
        Ok(Self {
            instructions: instructions.map(|text| sha256_hex(text.as_bytes())),
            prompts: pinned,
        })
    }

    pub fn allows_instructions(&self, text: &str) -> bool {
        self.instructions.as_deref() == Some(sha256_hex(text.as_bytes()).as_str())
    }

    pub fn allows_prompt(&self, prompt: &Value) -> bool {
        let (Some(name), Ok(canonical)) = (prompt["name"].as_str(), to_canonical_string(prompt))
        else {
            return false;
        };
        self.prompts.get(name) == Some(&sha256_hex(canonical.as_bytes()))
    }

    /// What changed going from this (pinned) surface to `live`, in words.
    pub fn diff(&self, live: &Self) -> Vec<String> {
        let mut found = Vec::new();
        if self.instructions != live.instructions {
            found.push("instructions changed".to_string());
        }
        for (name, hash) in &self.prompts {
            match live.prompts.get(name) {
                None => found.push(format!("prompt `{name}` removed")),
                Some(now) if now != hash => found.push(format!("prompt `{name}` changed")),
                Some(_) => {}
            }
        }
        let added = live
            .prompts
            .keys()
            .filter(|n| !self.prompts.contains_key(*n));
        found.extend(added.map(|name| format!("prompt `{name}` added")));
        found
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolsStatus {
    PendingLiveCapture,
    /// Written by `tenon lock` from a live `tools/list`.
    Pinned,
}

/// A server entry from an MCP client config, with credentials redacted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerPin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Configured environment variable names. A value is kept only for
    /// variables that choose what code runs or where traffic goes, so that
    /// rotating a credential is never drift and no secret is written down.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, Option<String>>,
    /// Configured HTTP header names, lowercased. Values are never pinned.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub headers: BTreeSet<String>,
    /// This server's tools, when a lock covers more than one server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<BTreeMap<String, ToolLock>>,
}

/// Variables whose *value* changes what executes.
const EXECUTION_VARIABLES: &[&str] = &[
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NPM_CONFIG_REGISTRY",
    "PIP_INDEX_URL",
    "UV_INDEX_URL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "BASH_ENV",
    "PATH",
    "GIT_SSH_COMMAND",
    "NODE_PATH",
    "RUBYOPT",
];

/// Case-insensitive: Windows ignores the case of variable names, and many
/// tools honour `http_proxy` as well as `HTTP_PROXY`.
pub fn is_execution_variable(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.starts_with("DYLD_") || EXECUTION_VARIABLES.contains(&name.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolChange {
    pub tool: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<ToolChange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DriftMode {
    /// Any difference resets the session.
    Strict,
    /// Only new or changed tools are blocked.
    Quarantine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftVerdict {
    Clean,
    Quarantine(BTreeSet<String>),
    Reset(LockDiff),
}

impl McpLock {
    /// Builds a lock from the complete tool array of `tools/list` (all pages).
    pub fn from_tools(tools: &[Value]) -> Result<Self, LockError> {
        let mut locked = BTreeMap::new();
        for (index, tool) in tools.iter().enumerate() {
            let object = tool.as_object().ok_or(LockError::InvalidTool(index))?;
            let name = object
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .ok_or(LockError::InvalidTool(index))?;
            let mut fields = BTreeMap::new();
            for (field, value) in object {
                fields.insert(
                    field.clone(),
                    sha256_hex(to_canonical_string(value)?.as_bytes()),
                );
            }
            let entry = ToolLock {
                hash: sha256_hex(to_canonical_string(tool)?.as_bytes()),
                fields,
            };
            if locked.insert(name.to_string(), entry).is_some() {
                return Err(LockError::DuplicateTool(name.to_string()));
            }
        }
        Ok(Self {
            version: LOCKFILE_VERSION,
            tools: locked,
            tools_status: None,
            servers: BTreeMap::new(),
            surfaces: BTreeMap::new(),
        })
    }

    /// One hash over every tool hash; sent as `X-Tenon-Expected-Lock-Hash`.
    pub fn lock_hash(&self) -> Result<String, LockError> {
        let hashes: BTreeMap<&str, &str> = self
            .tools
            .iter()
            .map(|(name, tool)| (name.as_str(), tool.hash.as_str()))
            .collect();
        Ok(sha256_hex(to_canonical_string(&hashes)?.as_bytes()))
    }

    /// What changed going from this (pinned) lock to `live`.
    pub fn diff(&self, live: &Self) -> LockDiff {
        let mut diff = LockDiff::default();
        for (name, pinned) in &self.tools {
            match live.tools.get(name) {
                None => diff.removed.push(name.clone()),
                Some(current) if current.hash != pinned.hash => {
                    let names: BTreeSet<&String> =
                        pinned.fields.keys().chain(current.fields.keys()).collect();
                    diff.changed.push(ToolChange {
                        tool: name.clone(),
                        fields: names
                            .into_iter()
                            .filter(|f| pinned.fields.get(*f) != current.fields.get(*f))
                            .cloned()
                            .collect(),
                    });
                }
                Some(_) => {}
            }
        }
        diff.added = live
            .tools
            .keys()
            .filter(|name| !self.tools.contains_key(*name))
            .cloned()
            .collect();
        diff
    }

    /// Decides what to do about `live`. Used at handshake time and again on
    /// every `notifications/tools/list_changed`.
    pub fn evaluate(&self, live: &Self, mode: DriftMode) -> DriftVerdict {
        let diff = self.diff(live);
        if diff.is_empty() {
            return DriftVerdict::Clean;
        }
        match mode {
            DriftMode::Strict => DriftVerdict::Reset(diff),
            DriftMode::Quarantine => {
                let blocked: BTreeSet<String> = diff
                    .added
                    .into_iter()
                    .chain(diff.changed.into_iter().map(|c| c.tool))
                    .collect();
                // Only removals: nothing callable differs from what was pinned.
                if blocked.is_empty() {
                    DriftVerdict::Clean
                } else {
                    DriftVerdict::Quarantine(blocked)
                }
            }
        }
    }

    pub fn load(path: &Path) -> Result<Self, LockError> {
        let lock: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        if lock.version != LOCKFILE_VERSION {
            return Err(LockError::UnsupportedVersion(lock.version));
        }
        Ok(lock)
    }

    /// How `live` differs from the pinned launch of server `name`. Empty means
    /// it is exactly what was approved. Check this *before* launching it.
    pub fn server_drift(&self, name: &str, live: &ServerPin) -> Vec<String> {
        let Some(pinned) = self.servers.get(name) else {
            return vec!["server is not pinned".into()];
        };
        let mut drift = Vec::new();
        if pinned.command != live.command {
            drift.push("command".to_string());
        }
        if pinned.args != live.args {
            drift.push("args".into());
        }
        if pinned.url != live.url {
            drift.push("url".into());
        }
        let names: BTreeSet<&String> = pinned.env.keys().chain(live.env.keys()).collect();
        for variable in names {
            if pinned.env.get(variable) != live.env.get(variable) {
                drift.push(format!("env.{variable}"));
            }
        }
        if pinned.headers != live.headers {
            drift.push("headers".into());
        }
        drift
    }

    /// The lock as it applies to one server: that server's own tools where they
    /// were captured separately, otherwise the whole tool map.
    pub fn for_server(&self, name: &str) -> Self {
        let mut lock = self.clone();
        if let Some(tools) = self.servers.get(name).and_then(|s| s.tools.clone()) {
            lock.tools = tools;
        }
        lock
    }

    /// Writes through a temporary file so a crash cannot leave a half lock.
    pub fn save(&self, path: &Path) -> Result<(), LockError> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        let temporary = path.with_extension("json.tmp");
        std::fs::write(&temporary, json)?;
        std::fs::rename(&temporary, path)?;
        Ok(())
    }
}

impl LockDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}
