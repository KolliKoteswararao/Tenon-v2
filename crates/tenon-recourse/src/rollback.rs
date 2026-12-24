//! Takes changes back, newest first. Nothing is touched unless every file to be
//! restored is still where, and as, the agent left it.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tenon_protocol::canonical::sha256_hex;
use tenon_protocol::crypto::Keypair;
use tenon_protocol::now_ms;
use tenon_protocol::receipt::{Decision, Event, UndoInfo, append_in};
use tenon_protocol::taint::TaintState;

use crate::blobs::{clear_readonly, write_atomic};
use crate::compensator::{self, Inverse};
use crate::conflict::{self, DELETED, DIRECTORY};
use crate::wal::{Frame, Inner, Journal, Status, WalError};

/// A receipt or session id shorter than this is too easy to hit by accident.
const MIN_PREFIX: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// The newest calls that can still be undone.
    Last(usize),
    /// One call, by the id of either of its receipts, or a prefix of it.
    Receipt(String),
    /// Everything a session changed.
    Session(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub selector: Selector,
    pub dry_run: bool,
    /// Overwrite what was changed since. Never passes a path guard.
    pub force: bool,
}

/// An inverse call to make on a server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Call {
    pub receipt_id: String,
    pub server: String,
    pub tool: String,
    pub arguments: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Executed {
    Done,
    /// No live connection to that server.
    Unreachable,
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    RolledBack,
    /// What would be done. For an external call with no live server, what
    /// still has to be.
    Planned,
    Conflict,
    /// A path guard refused it.
    Refused,
    AlreadyRolledBack,
    /// The call changed nothing that can be restored.
    Unchanged,
    /// Older than `retention_days`.
    Expired,
    /// Left alone because another step did not go through.
    Skipped,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Restore,
    Delete,
    Compensate,
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub receipt_id: String,
    pub tool: String,
    pub lane: String,
    pub target: Option<String>,
    pub action: Action,
    pub outcome: Outcome,
    pub detail: String,
    pub expected_hash: Option<String>,
    pub current_hash: Option<String>,
    pub call: Option<Call>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub dry_run: bool,
    /// Newest first, the order in which they are undone.
    pub items: Vec<Item>,
}

impl Report {
    /// For a dry run, nothing would be refused. Otherwise, everything asked for
    /// is now undone.
    pub fn ok(&self) -> bool {
        self.items.iter().all(|item| match item.outcome {
            Outcome::RolledBack | Outcome::AlreadyRolledBack | Outcome::Unchanged => true,
            Outcome::Planned => self.dry_run,
            _ => false,
        })
    }

    pub fn conflicted(&self) -> bool {
        self.items.iter().any(|i| i.outcome == Outcome::Conflict)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RollbackError {
    #[error(transparent)]
    Wal(#[from] WalError),
    #[error("`{0}` is too short: give at least {MIN_PREFIX} characters")]
    TooShort(String),
    #[error("`{0}` matches more than one; give more characters")]
    Ambiguous(String),
}

fn item(inner: &Inner, frame: &Frame, outcome: Outcome, detail: impl Into<String>) -> Item {
    Item {
        receipt_id: frame.receipt_id.clone(),
        tool: frame.tool.clone(),
        lane: frame.lane.clone(),
        target: frame.target.as_deref().map(|t| inner.shown(t)),
        action: Action::None,
        outcome,
        detail: detail.into(),
        expected_hash: None,
        current_hash: None,
        call: None,
    }
}

/// The frames `selector` names, newest first.
fn select(
    inner: &Inner,
    connection: &Connection,
    selector: &Selector,
) -> Result<Result<Vec<Frame>, RollbackError>, WalError> {
    let all = inner.frames(connection, "?2 = ''", "")?;
    let cutoff = inner.cutoff();
    let prefixed = |prefix: &str, key: &dyn Fn(&Frame) -> (String, Vec<String>)| {
        let exact = all.iter().any(|f| key(f).1.iter().any(|id| id == prefix));
        let mut matched = BTreeSet::new();
        let frames: Vec<Frame> = all
            .iter()
            .filter(|frame| {
                let (group, ids) = key(frame);
                // An id given in full means that one and no other.
                let hit = ids.iter().any(|id| match exact {
                    true => id == prefix,
                    false => id.starts_with(prefix),
                });
                if hit {
                    matched.insert(group);
                }
                hit
            })
            .cloned()
            .collect();
        match matched.len() {
            1 if !exact && prefix.len() < MIN_PREFIX => {
                Err(RollbackError::TooShort(prefix.to_string()))
            }
            0 | 1 => Ok(frames),
            _ => Err(RollbackError::Ambiguous(prefix.to_string())),
        }
    };
    Ok(match selector {
        Selector::Last(count) => {
            let mut calls = BTreeSet::new();
            for frame in all.iter().filter(|f| f.open() && !f.expired(cutoff)) {
                if calls.len() == *count {
                    break;
                }
                calls.insert(frame.wal_id.clone());
            }
            Ok(all
                .iter()
                .filter(|f| calls.contains(&f.wal_id))
                .cloned()
                .collect())
        }
        Selector::Receipt(id) => prefixed(id, &|f| {
            let ids = [Some(&f.receipt_id), f.commit_receipt_id.as_ref()];
            (
                f.wal_id.clone(),
                ids.into_iter().flatten().cloned().collect(),
            )
        }),
        Selector::Session(id) => {
            prefixed(id, &|f| (f.session_id.clone(), vec![f.session_id.clone()]))
        }
    })
}

/// Whether a folder holds anything that will still be there when it is its turn.
fn occupied(path: &Path, planned: &HashMap<PathBuf, String>) -> io::Result<bool> {
    for entry in fs::read_dir(path)? {
        if planned.get(&entry?.path()).map(String::as_str) != Some(DELETED) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What one frame needs, given what the newer ones will have done by then.
fn plan(
    inner: &Inner,
    frame: &Frame,
    force: bool,
    planned: &mut HashMap<PathBuf, String>,
) -> Result<Item, WalError> {
    let with = |outcome, detail: &str| item(inner, frame, outcome, detail);
    if frame.status == Status::RolledBack {
        return Ok(with(Outcome::AlreadyRolledBack, "already rolled back"));
    }
    if !frame.open() {
        return Ok(with(Outcome::Unchanged, "there is nothing to restore"));
    }
    if frame.expired(inner.cutoff()) {
        return Ok(with(Outcome::Expired, "older than retention_days"));
    }
    let Some(target) = &frame.target else {
        let stored: Inverse = serde_json::from_str(frame.inverse.as_deref().unwrap_or("null"))?;
        return Ok(match compensator::render(&stored) {
            Ok(arguments) => Item {
                action: Action::Compensate,
                call: Some(Call {
                    receipt_id: frame.receipt_id.clone(),
                    server: frame.server.clone(),
                    tool: stored.inverse_tool,
                    arguments,
                }),
                ..with(Outcome::Planned, "call the inverse tool")
            },
            Err(error) => with(Outcome::Failed, &error.to_string()),
        });
    };
    let path = match inner.recheck(target) {
        Ok(path) => path,
        Err(reason) => return Ok(with(Outcome::Refused, &reason)),
    };
    let current = match planned.get(&path) {
        Some(state) => state.clone(),
        None => conflict::state_of(&path)?,
    };
    let before = frame.before();
    let mut found = with(Outcome::Planned, "");
    found.expected_hash = frame.after.clone();
    found.current_hash = Some(current.clone());
    if current == before {
        found.detail = "already as it was".into();
        planned.insert(path, before);
        return Ok(found);
    }
    if !force
        && let Err(error) = conflict::check(
            found.target.as_deref().unwrap_or_default(),
            frame.after.as_deref(),
            &current,
        )
    {
        found.outcome = Outcome::Conflict;
        found.detail = error.to_string();
        return Ok(found);
    }
    // A folder is only ever removed when empty, forced or not.
    if current == DIRECTORY && (before != DELETED || occupied(&path, planned)?) {
        found.outcome = Outcome::Conflict;
        found.detail = "the folder is not empty".into();
        return Ok(found);
    }
    (found.action, found.detail) = match before == DELETED {
        true => (Action::Delete, "remove what the call created".into()),
        false => (Action::Restore, "restore the earlier content".into()),
    };
    planned.insert(path, before);
    Ok(found)
}

fn restore(inner: &Inner, frame: &Frame, path: &Path, current: &str) -> Result<(), WalError> {
    let refused = |reason: &str| WalError::Refused {
        path: path.to_string_lossy().into_owned(),
        reason: reason.into(),
    };
    if current == conflict::OTHER {
        return Err(refused("it is now a link or a device"));
    }
    let Some(blob) = &frame.before_blob else {
        // Nothing was there, or a folder that the call did not make.
        if !frame.before_existed {
            if current == DIRECTORY {
                fs::remove_dir(path)?;
            } else {
                clear_readonly(path);
                fs::remove_file(path)?;
            }
        }
        return Ok(());
    };
    if current == DIRECTORY {
        return Err(refused("a folder is there now"));
    }
    let bytes = inner.blobs.get(blob)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    // Again, now that every folder above it exists.
    inner
        .recheck(&path.to_string_lossy())
        .map_err(|reason| refused(&reason))?;
    let mode = frame.before_mode;
    write_atomic(path, &bytes, mode)?;
    Ok(())
}

/// The `UNDO` receipt and the new status, in the caller's transaction.
fn finish(
    inner: &Inner,
    connection: &Connection,
    keypair: &Keypair,
    frame: &Frame,
    before: Option<String>,
    after: Option<String>,
) -> Result<(), WalError> {
    let event = Event {
        timestamp_ms: now_ms(),
        session_id: frame.session_id.clone(),
        client_id: "tenon-undo".into(),
        tool: Some(frame.tool.clone()),
        decision: Decision::Undo,
        taint: TaintState::Clean,
        request_sha256: sha256_hex(frame.wal_id.as_bytes()),
        detail: format!("rolled back {}", frame.receipt_id),
    };
    let undo = UndoInfo {
        workspace: inner.workspace.clone(),
        server: frame.server.clone(),
        lane: frame.lane.clone(),
        wal_id: Some(frame.wal_id.clone()),
        before_hash: before,
        after_hash: after,
        undoes: Some(frame.receipt_id.clone()),
        ..UndoInfo::default()
    };
    let receipt = append_in(connection, keypair, event, Some(undo))?;
    connection.execute(
        "UPDATE undo_frames SET status = 'ROLLED_BACK', rolled_back_at = ?1,
             undo_receipt_id = ?2
         WHERE seq = ?3",
        params![
            i64::try_from(now_ms()).unwrap_or(i64::MAX),
            receipt.hash,
            frame.seq
        ],
    )?;
    Ok(())
}

fn mark_conflict(connection: &Connection, seq: i64) -> Result<(), WalError> {
    connection.execute(
        "UPDATE undo_frames SET status = 'CONFLICT' WHERE seq = ?1 AND status != 'ROLLED_BACK'",
        [seq],
    )?;
    Ok(())
}

/// Restores one file. The write lock is held throughout, so that two undos of
/// the same frame cannot both act.
fn apply_file(
    inner: &Inner,
    connection: &mut Connection,
    keypair: &Keypair,
    seq: i64,
    force: bool,
) -> Result<Option<Item>, WalError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(frame) = inner.frame(&transaction, seq)? else {
        return Ok(None);
    };
    let mut planned = HashMap::new();
    let mut found = plan(inner, &frame, force, &mut planned)?;
    match (found.outcome, &frame.target) {
        (Outcome::Planned, Some(target)) => {
            let path = PathBuf::from(target);
            let current = found.current_hash.clone().unwrap_or_default();
            if found.action != Action::None
                && let Err(error) = restore(inner, &frame, &path, &current)
            {
                found.outcome = Outcome::Failed;
                found.detail = error.to_string();
                return Ok(Some(found));
            }
            let before = Some(frame.before());
            finish(inner, &transaction, keypair, &frame, Some(current), before)?;
            found.outcome = Outcome::RolledBack;
        }
        (Outcome::Conflict, _) => mark_conflict(&transaction, seq)?,
        _ => {}
    }
    transaction.commit()?;
    Ok(Some(found))
}

/// Claims an inverse call, so that it is made once. False if already claimed.
fn claim(
    inner: &Inner,
    connection: &mut Connection,
    seq: i64,
    force: bool,
) -> Result<bool, WalError> {
    let changed = connection.execute(
        "UPDATE undo_frames SET rolled_back_at = ?1
         WHERE seq = ?2 AND workspace_id = ?3 AND status != 'ROLLED_BACK'
           AND (rolled_back_at IS NULL OR ?4)",
        params![
            i64::try_from(now_ms()).unwrap_or(i64::MAX),
            seq,
            inner.workspace,
            force
        ],
    )?;
    Ok(changed == 1)
}

fn settle(
    inner: &Inner,
    connection: &mut Connection,
    keypair: &Keypair,
    seq: i64,
    done: bool,
) -> Result<(), WalError> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(frame) = inner.frame(&transaction, seq)? {
        if done {
            finish(inner, &transaction, keypair, &frame, None, None)?;
        } else {
            transaction.execute(
                "UPDATE undo_frames SET rolled_back_at = NULL
                 WHERE seq = ?1 AND status != 'ROLLED_BACK'",
                [seq],
            )?;
        }
    }
    transaction.commit()?;
    Ok(())
}

/// Undoes what `request` names. `compensate` makes an inverse call on a live
/// server, or says there is none.
pub async fn rollback<C, F>(
    journal: &Journal,
    request: Request,
    compensate: C,
) -> Result<Report, RollbackError>
where
    C: Fn(Call) -> F,
    F: Future<Output = Executed>,
{
    let Request {
        selector,
        dry_run,
        force,
    } = request;
    // First everything is examined, newest first; nothing is changed yet.
    let examined = journal
        .run(move |inner, connection, _| {
            let frames = match select(inner, connection, &selector)? {
                Ok(frames) => frames,
                Err(error) => return Ok(Err(error)),
            };
            let mut planned = HashMap::new();
            let mut steps = Vec::new();
            for frame in frames {
                let found = plan(inner, &frame, force, &mut planned)?;
                steps.push((frame.seq, found));
            }
            let blocked = steps
                .iter()
                .any(|(_, i)| matches!(i.outcome, Outcome::Conflict | Outcome::Refused));
            if blocked && !dry_run {
                for (seq, found) in &mut steps {
                    match found.outcome {
                        Outcome::Conflict => mark_conflict(connection, *seq)?,
                        Outcome::Planned => {
                            found.outcome = Outcome::Skipped;
                            found.detail = "nothing was changed".into();
                        }
                        _ => {}
                    }
                }
            }
            Ok(Ok(steps))
        })
        .await??;

    let mut items = Vec::new();
    let mut stopped = false;
    for (seq, mut found) in examined {
        if dry_run || found.outcome != Outcome::Planned {
            items.push(found);
            continue;
        }
        if stopped {
            found.outcome = Outcome::Skipped;
            found.detail = "a newer change could not be undone".into();
            items.push(found);
            continue;
        }
        match found.call.clone() {
            None => {
                let applied = journal
                    .run(move |inner, connection, keypair| {
                        apply_file(inner, connection, keypair, seq, force)
                    })
                    .await?;
                if let Some(applied) = applied {
                    // Older changes rest on this one.
                    stopped = !matches!(
                        applied.outcome,
                        Outcome::RolledBack | Outcome::AlreadyRolledBack
                    );
                    items.push(applied);
                }
            }
            Some(call) => {
                let claimed = journal
                    .run(move |inner, connection, _| claim(inner, connection, seq, force))
                    .await?;
                if !claimed {
                    found.outcome = Outcome::Failed;
                    found.detail =
                        "another undo of this call is running or was interrupted; check the \
                         server, then use --force"
                            .into();
                    items.push(found);
                    continue;
                }
                let executed = compensate(call).await;
                let done = executed == Executed::Done;
                journal
                    .run(move |inner, connection, keypair| {
                        settle(inner, connection, keypair, seq, done)
                    })
                    .await?;
                match executed {
                    Executed::Done => found.outcome = Outcome::RolledBack,
                    Executed::Unreachable => {
                        found.detail =
                            "NOT done: no live connection to this server; make this call yourself"
                                .into();
                    }
                    Executed::Failed(reason) => {
                        found.outcome = Outcome::Failed;
                        found.detail = reason;
                    }
                }
                items.push(found);
            }
        }
    }
    Ok(Report { dry_run, items })
}
