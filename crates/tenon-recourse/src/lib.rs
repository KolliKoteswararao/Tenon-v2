//! Deterministic undo for tool calls. No model and no network I/O live here:
//! the caller classifies a call into a [`lanes::Lane`], snapshots it through the
//! [`wal::Journal`] before it runs, and rolls it back with
//! [`rollback::rollback`].

pub mod blast_radius;
pub mod blobs;
pub mod compensator;
pub mod config;
pub mod conflict;
pub mod lanes;
pub mod rollback;
pub mod wal;

use std::path::{Path, PathBuf};

/// The containment rules every snapshot and every restore must pass.
/// `tenon-proxy` implements this with its `paths.rs` sandbox.
pub trait PathGuard: Send + Sync {
    /// The canonical workspace folder.
    fn root(&self) -> &Path;

    /// The real location of `path`, if it may be written: inside the workspace,
    /// not a protected location and not a control file. Otherwise why not.
    fn writable(&self, path: &str) -> Result<PathBuf, String>;
}
