//! The `tenon.toml` sections this crate reads. Every field has a default, so a
//! file written before they existed still loads.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// What to do when a file cannot be snapshotted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnLimit {
    /// Ask a person, as for any irreversible call.
    #[default]
    Hold,
    Refuse,
}

/// `[undo]`
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct UndoSection {
    pub enabled: bool,
    /// Largest file that is snapshotted before a change.
    pub max_snapshot_bytes: u64,
    /// Largest size of `.tenon/blobs` in all.
    pub max_blob_bytes: u64,
    /// After this long a change can no longer be undone and its snapshot may be
    /// pruned.
    pub retention_days: u64,
    pub on_limit: OnLimit,
}

impl Default for UndoSection {
    fn default() -> Self {
        Self {
            enabled: true,
            max_snapshot_bytes: 5 * 1024 * 1024,
            max_blob_bytes: 256 * 1024 * 1024,
            retention_days: 7,
            on_limit: OnLimit::Hold,
        }
    }
}

/// `[blast_radius]`: how much one session may change before it is stopped.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct BlastRadiusSection {
    pub enabled: bool,
    pub max_files_modified: u64,
    pub max_deletes: u64,
    pub max_writes: u64,
    pub max_external_calls: u64,
}

impl Default for BlastRadiusSection {
    fn default() -> Self {
        Self {
            enabled: true,
            max_files_modified: 50,
            max_deletes: 10,
            max_writes: 200,
            max_external_calls: 100,
        }
    }
}

/// One `[[compensators]]` entry: how to take back an external write.
#[derive(Debug, Clone, Deserialize)]
pub struct CompensatorRule {
    pub tool: String,
    /// Limits the rule to one configured server.
    #[serde(default)]
    pub server: Option<String>,
    pub inverse_tool: String,
    /// Name to JSON pointer: `/id` in the result, or `args:/repo` in the call.
    #[serde(default)]
    pub capture: BTreeMap<String, String>,
    /// Arguments of the inverse call. `{name}` is replaced by a capture.
    #[serde(default)]
    pub arg_template: BTreeMap<String, Value>,
}
