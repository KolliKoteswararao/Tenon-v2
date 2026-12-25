//! Binds `tenon-recourse` to the gateway: the path sandbox guards every
//! snapshot and restore, and each call is placed in a lane.
//!
//! Nothing here can loosen a verdict. A lane only adds a `HOLD`, and the
//! security checks run first, so a refused call is never snapshotted.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::Value;
use tenon_protocol::receipt::{ReceiptSender, UndoInfo};
use tenon_protocol::store::Scope;
use tenon_protocol::taint::TaintState;
use tenon_recourse::PathGuard;
use tenon_recourse::blast_radius::{BlastRadiusTracker, Footprint};
use tenon_recourse::blobs::BlobStore;
use tenon_recourse::compensator::{Inverse, rule_for};
use tenon_recourse::config::{CompensatorRule, OnLimit};
use tenon_recourse::lanes::{self, Lane, Role};
use tenon_recourse::wal::{Journal, Plan, WalError, workspace_id};

use crate::classify::words;
use crate::config::Policy;
use crate::paths::Sandbox;
use crate::rpc::strings;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const DELETE_WORDS: &[&str] = &["delete", "remove", "unlink", "drop", "destroy", "purge"];
/// Argument names counted as files by the blast radius.
const FILE_ARGUMENTS: &[&str] = &[
    "path",
    "paths",
    "file_path",
    "filepath",
    "filename",
    "file",
    "files",
    "target_file",
    "source",
    "destination",
];

/// `paths.rs` as the rule for what may be snapshotted and restored.
pub struct SandboxGuard(pub Sandbox);

impl PathGuard for SandboxGuard {
    fn root(&self) -> &Path {
        self.0.root()
    }

    fn writable(&self, path: &str) -> Result<PathBuf, String> {
        let resolved = self.0.check(path).map_err(|e| e.to_string())?;
        if resolved.control {
            return Err(format!("path `{path}` is a control file"));
        }
        if !resolved.inside_workspace {
            return Err(format!("path `{path}` is outside the workspace"));
        }
        Ok(resolved.path)
    }
}

/// The undo log of the workspace `sandbox` guards, stored beside the receipts.
pub async fn journal(
    policy: &Policy,
    state_dir: &Path,
    sandbox: &Sandbox,
    receipts: ReceiptSender,
) -> Result<Journal, WalError> {
    let blobs = BlobStore::new(
        state_dir.join("blobs"),
        policy.undo.max_snapshot_bytes,
        policy.undo.max_blob_bytes,
    );
    Journal::open(
        receipts,
        Arc::new(SandboxGuard(sandbox.clone())),
        blobs,
        policy.undo.retention_days.saturating_mul(DAY_MS),
    )
    .await
}

/// What to do with a call, decided before it runs.
#[derive(Debug)]
pub struct Placement {
    /// The lane it is in, after taint.
    pub lane: Lane,
    /// How to take it back, if it runs without being asked about.
    pub plan: Option<Plan>,
    /// Why a person has to be asked.
    pub hold: Option<String>,
    /// Why it must not run.
    pub block: Option<String>,
    /// It should have had a way back and cannot: the person asked must hear it.
    pub irreversible: bool,
}

/// One session's lanes, snapshots and limits.
pub struct Recourse {
    journal: Option<Journal>,
    /// Why there is no journal, when there should be one.
    failure: Option<String>,
    /// `[undo] enabled`: lanes, `L3` holds and snapshots.
    lanes_on: bool,
    workspace: String,
    server: String,
    /// The server changes files on this machine.
    local_files: bool,
    overrides: BTreeMap<String, Lane>,
    compensators: Vec<CompensatorRule>,
    on_limit: OnLimit,
    sandbox: Sandbox,
    tracker: Mutex<BlastRadiusTracker>,
}

impl Recourse {
    /// `None` when the policy turns off both undo and the limits. Without
    /// receipts nothing can be snapshotted, and reversible calls are held.
    pub async fn open(
        policy: &Policy,
        state_dir: &Path,
        sandbox: &Sandbox,
        receipts: Option<ReceiptSender>,
        server: &str,
        local_files: bool,
    ) -> Option<Self> {
        if !policy.undo.enabled && !policy.blast_radius.enabled {
            return None;
        }
        let mut failure = None;
        let journal = match receipts {
            Some(receipts) if policy.undo.enabled => {
                match journal(policy, state_dir, sandbox, receipts).await {
                    Ok(journal) => Some(journal),
                    Err(error) => {
                        eprintln!("tenon: undo is off: {error}");
                        failure = Some(error.to_string());
                        None
                    }
                }
            }
            _ => None,
        };
        Some(Self {
            journal,
            failure,
            lanes_on: policy.undo.enabled,
            workspace: workspace_id(sandbox.root()),
            server: server.to_string(),
            local_files,
            overrides: policy.lanes.clone(),
            compensators: policy.compensators.clone(),
            on_limit: policy.undo.on_limit,
            sandbox: sandbox.clone(),
            tracker: Mutex::new(BlastRadiusTracker::new(policy.blast_radius.clone())),
        })
    }

    pub fn journal(&self) -> Option<&Journal> {
        self.journal.as_ref()
    }

    /// Why undo is off although the policy asks for it.
    pub fn undo_failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    fn tracker(&self) -> MutexGuard<'_, BlastRadiusTracker> {
        self.tracker.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn rule(&self, tool: &str) -> Option<&CompensatorRule> {
        rule_for(&self.compensators, &self.server, tool)
    }

    /// The lane before taint is considered. `None` with undo off.
    pub fn lane(&self, tool: &str, arguments: &Value, scope: Scope) -> Option<Lane> {
        self.lanes_on.then(|| {
            lanes::classify(
                tool,
                arguments,
                scope,
                &self.overrides,
                self.rule(tool).is_some(),
            )
        })
    }

    /// What a receipt says about a call that has no snapshot.
    pub fn info(&self, lane: Lane) -> UndoInfo {
        UndoInfo {
            workspace: self.workspace.clone(),
            server: self.server.clone(),
            lane: lane.as_str().into(),
            ..UndoInfo::default()
        }
    }

    /// What this call would add to the session's counters.
    pub fn footprint(
        &self,
        tool: &str,
        arguments: &Value,
        scope: Scope,
        lane: Option<Lane>,
        sends: bool,
    ) -> Footprint {
        let targets = lanes::fs_targets(tool, arguments, lane == Some(Lane::L1));
        let write = scope != Scope::Read || lane.is_some_and(|l| l >= Lane::L2);
        let mut files = BTreeSet::new();
        if write {
            let mut found = Vec::new();
            strings(arguments, "", &mut found);
            let named = found
                .into_iter()
                .filter(|(key, _)| FILE_ARGUMENTS.contains(&key.to_ascii_lowercase().as_str()))
                .map(|(_, path)| path.to_string());
            let targeted = targets.iter().flatten().map(|t| t.path.clone());
            for path in named.chain(targeted) {
                // Two spellings of one file count once.
                files.insert(match self.sandbox.check(&path) {
                    Ok(resolved) => resolved.path.to_string_lossy().into_owned(),
                    Err(_) => path,
                });
            }
        }
        let deletes = write
            && words(tool)
                .iter()
                .any(|w| DELETE_WORDS.contains(&w.as_str()));
        Footprint {
            files,
            delete: deletes || targets.iter().flatten().any(|t| t.role == Role::Delete),
            write,
            external: sends || scope == Scope::Network || lane == Some(Lane::L2),
        }
    }

    /// Why the call would go past a limit, in words that say what to do next.
    pub fn over_limit(&self, call: &Footprint, session_id: &str) -> Option<String> {
        let error = self.tracker().check(call).err()?;
        Some(format!(
            "{error} by session {session_id}. Review it with `tenon history --session \
             {session_id}`, revert it with `tenon undo --session {session_id}`, or raise the \
             limit under [blast_radius] in tenon.toml"
        ))
    }

    /// Counts a call that is being sent.
    pub fn count(&self, call: &Footprint) {
        self.tracker().record(call);
    }

    /// Places a call that passed the security checks. Reads the filesystem.
    ///
    /// A file write that taint alone turned into `L3` keeps its snapshot plan,
    /// taken once a person lets it through. An escalated external write keeps
    /// its plan only in audit mode, where it runs without being asked about.
    pub fn place(
        &self,
        tool: &str,
        arguments: &Value,
        base: Lane,
        taint: TaintState,
        enforcing: bool,
    ) -> Placement {
        let lane = lanes::escalate(base, taint);
        let mut placement = Placement {
            lane,
            plan: None,
            hold: None,
            block: None,
            irreversible: false,
        };
        if lane == Lane::L3 {
            placement.hold = Some(match base {
                Lane::L3 => "L3: irreversible or unclassified side effect".into(),
                _ => format!("L3: an {} call in a tainted session", base.as_str()),
            });
            if enforcing && base != Lane::L1 {
                return placement;
            }
        }
        match base {
            Lane::L1 => self.place_files(tool, arguments, &mut placement),
            Lane::L2 => match (self.rule(tool), &self.journal) {
                (Some(rule), Some(_)) => {
                    placement.plan = Some(Plan::External(Inverse::new(rule, arguments)));
                }
                _ => self.irreversible(&mut placement, "the undo log is unavailable"),
            },
            Lane::L0 | Lane::L3 => {}
        }
        placement
    }

    fn irreversible(&self, placement: &mut Placement, why: &str) {
        placement.lane = Lane::L3;
        placement.plan = None;
        placement.irreversible = true;
        let why = format!("L3: this change cannot be undone: {why}");
        match self.on_limit {
            OnLimit::Hold => placement.hold = Some(why),
            OnLimit::Refuse => placement.block = Some(why),
        }
    }

    fn place_files(&self, tool: &str, arguments: &Value, placement: &mut Placement) {
        let declared = self.overrides.get(tool) == Some(&Lane::L1);
        let Some(journal) = &self.journal else {
            return self.irreversible(placement, "the undo log is unavailable");
        };
        if !self.local_files {
            return self.irreversible(placement, "the server is not on this machine");
        }
        let Some(targets) = lanes::fs_targets(tool, arguments, declared) else {
            return self.irreversible(placement, "the files it changes cannot be named");
        };
        match journal.inspect(&targets) {
            Ok(()) => placement.plan = Some(Plan::Files(targets)),
            // The path guard: in enforce mode the call was refused already, and
            // in audit mode it runs without anything having been read.
            Err(WalError::Refused { .. }) => {}
            Err(error) => self.irreversible(placement, &error.to_string()),
        }
    }
}
