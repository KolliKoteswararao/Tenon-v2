//! The write-ahead log. A frame is stored `PENDING`, with its snapshot and its
//! receipt, before the call reaches the server, and completed when it answers.
//! Everything runs on the receipt writer's thread, inside one transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use serde::Serialize;
use serde_json::Value;
use tenon_protocol::canonical::sha256_hex;
use tenon_protocol::crypto::{Keypair, random_hex};
use tenon_protocol::now_ms;
use tenon_protocol::receipt::{
    Decision, Event, ReceiptBody, ReceiptError, ReceiptSender, UndoInfo, append_in,
};
use tenon_protocol::taint::TaintState;

use crate::PathGuard;
use crate::blobs::{BlobError, BlobStore};
use crate::compensator::Inverse;
use crate::conflict::{self, DELETED, DIRECTORY};
use crate::lanes::{Lane, Role, Target};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS undo_frames (
    seq               INTEGER PRIMARY KEY AUTOINCREMENT,
    wal_id            TEXT NOT NULL,
    receipt_id        TEXT NOT NULL,
    commit_receipt_id TEXT,
    workspace_id      TEXT NOT NULL,
    session_id        TEXT NOT NULL,
    server            TEXT NOT NULL,
    lane              TEXT NOT NULL,
    tool_name         TEXT NOT NULL,
    target_path       TEXT,
    before_blob_hash  TEXT,
    before_existed    INTEGER,
    before_mode       INTEGER,
    after_hash        TEXT,
    compensator_json  TEXT,
    status            TEXT NOT NULL
        CHECK (status IN ('PENDING','COMMITTED','ROLLED_BACK','FAILED','CONFLICT')),
    reversible        INTEGER NOT NULL DEFAULT 0,
    created_ms        INTEGER NOT NULL,
    rolled_back_at    INTEGER,
    undo_receipt_id   TEXT
);
CREATE INDEX IF NOT EXISTS undo_frames_workspace ON undo_frames (workspace_id, seq);
CREATE INDEX IF NOT EXISTS undo_frames_call ON undo_frames (wal_id);
";

const COLUMNS: &str = "seq, wal_id, receipt_id, commit_receipt_id, session_id, server, lane, \
     tool_name, target_path, before_blob_hash, before_existed, before_mode, after_hash, \
     compensator_json, status, reversible, created_ms";

#[derive(Debug, thiserror::Error)]
pub enum WalError {
    #[error(transparent)]
    Receipt(#[from] ReceiptError),
    #[error("undo log: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("undo log encoding: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Blob(#[from] BlobError),
    #[error("undo log: {0}")]
    Io(#[from] io::Error),
    /// The containment rules refuse the path.
    #[error("`{path}` is not snapshotted: {reason}")]
    Refused { path: String, reason: String },
    /// Allowed, but there is no way to restore it.
    #[error("`{path}` cannot be snapshotted: {reason}")]
    Unsnapshotable { path: String, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    Pending,
    Committed,
    RolledBack,
    Failed,
    Conflict,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Committed => "COMMITTED",
            Self::RolledBack => "ROLLED_BACK",
            Self::Failed => "FAILED",
            Self::Conflict => "CONFLICT",
        }
    }

    fn parse(text: &str) -> Self {
        match text {
            "COMMITTED" => Self::Committed,
            "ROLLED_BACK" => Self::RolledBack,
            "FAILED" => Self::Failed,
            "CONFLICT" => Self::Conflict,
            _ => Self::Pending,
        }
    }
}

/// What the gateway knows about a call when it snapshots it.
#[derive(Debug, Clone)]
pub struct CallInfo {
    pub session_id: String,
    pub client_id: String,
    pub server: String,
    pub tool: String,
    pub lane: Lane,
    pub taint: TaintState,
    pub request_sha256: String,
    /// Goes into the decision receipt.
    pub detail: String,
}

/// How the call will be taken back.
#[derive(Debug, Clone)]
pub enum Plan {
    /// Restore these files.
    Files(Vec<Target>),
    /// Make the inverse call.
    External(Inverse),
}

/// A call whose frames are stored and which may now be sent.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub wal_id: String,
    /// The decision receipt: the id a person undoes by.
    pub receipt_id: String,
    pub info: CallInfo,
}

/// What the server answered.
#[derive(Debug, Clone)]
pub struct Response {
    /// A JSON-RPC error, or a result with `isError`.
    pub failed: bool,
    pub result: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    /// The receipt that carries `after_hash`.
    pub receipt_id: String,
    pub status: Status,
    pub reversible: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Frame {
    pub seq: i64,
    pub wal_id: String,
    pub receipt_id: String,
    pub commit_receipt_id: Option<String>,
    pub session_id: String,
    pub server: String,
    pub lane: String,
    pub tool: String,
    pub target: Option<String>,
    pub before_blob: Option<String>,
    pub before_existed: bool,
    pub before_mode: Option<u32>,
    pub after: Option<String>,
    pub inverse: Option<String>,
    pub status: Status,
    pub reversible: bool,
    pub created_ms: u64,
}

impl Frame {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            seq: row.get(0)?,
            wal_id: row.get(1)?,
            receipt_id: row.get(2)?,
            commit_receipt_id: row.get(3)?,
            session_id: row.get(4)?,
            server: row.get(5)?,
            lane: row.get(6)?,
            tool: row.get(7)?,
            target: row.get(8)?,
            before_blob: row.get(9)?,
            before_existed: row.get::<_, Option<bool>>(10)?.unwrap_or(false),
            before_mode: row.get(11)?,
            after: row.get(12)?,
            inverse: row.get(13)?,
            status: Status::parse(&row.get::<_, String>(14)?),
            reversible: row.get(15)?,
            created_ms: row.get::<_, i64>(16)?.unsigned_abs(),
        })
    }

    /// The state rollback would put the path back into.
    pub fn before(&self) -> String {
        match (&self.before_blob, self.before_existed) {
            (Some(blob), _) => blob.clone(),
            (None, true) => DIRECTORY.into(),
            (None, false) => DELETED.into(),
        }
    }

    pub fn expired(&self, cutoff_ms: u64) -> bool {
        self.created_ms < cutoff_ms
    }

    /// Whether there may be something to take back.
    pub fn open(&self) -> bool {
        self.status != Status::RolledBack
            && (self.reversible || (self.status == Status::Pending && self.target.is_some()))
    }
}

/// One line of `tenon history`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    pub receipt_id: String,
    pub timestamp_ms: u64,
    pub session_id: String,
    pub server: String,
    pub tool: String,
    pub lane: String,
    pub decision: Decision,
    /// Absent when nothing was snapshotted.
    pub status: Option<Status>,
    pub target: Option<String>,
    /// Undo would do something.
    pub reversible: bool,
}

pub(crate) struct Inner {
    pub guard: Arc<dyn PathGuard>,
    pub blobs: BlobStore,
    pub workspace: String,
    pub retention_ms: u64,
}

/// The undo log of one workspace. Frames of another are never read.
#[derive(Clone)]
pub struct Journal {
    pub(crate) receipts: ReceiptSender,
    pub(crate) inner: Arc<Inner>,
}

fn same_path(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        a == b
    }
}

impl Inner {
    pub fn cutoff(&self) -> u64 {
        now_ms().saturating_sub(self.retention_ms)
    }

    /// Where `raw` would be changed, if that place can be restored later.
    fn resolve(&self, raw: &str) -> Result<PathBuf, WalError> {
        let cannot = |reason: &str| WalError::Unsnapshotable {
            path: raw.to_string(),
            reason: reason.into(),
        };
        let resolved = self
            .guard
            .writable(raw)
            .map_err(|reason| WalError::Refused {
                path: raw.to_string(),
                reason,
            })?;
        let file_url = raw
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("file:"));
        if raw.starts_with('~') || file_url {
            return Err(cannot("only a plain path can be"));
        }
        // `name:stream` is an alternate data stream on Windows.
        let after_drive = raw.get(2..).unwrap_or_default();
        if cfg!(windows) && after_drive.contains(':') {
            return Err(cannot("it names a data stream"));
        }
        let written = self.guard.root().join(raw);
        if written.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
            return Err(cannot("it is a symbolic link"));
        }
        if same_path(&resolved, self.guard.root()) {
            return Err(cannot("it is the workspace itself"));
        }
        Ok(resolved)
    }

    /// The path a frame recorded, if it still is that very place. A link
    /// swapped in since, at the file or any folder above it, refuses it.
    pub fn recheck(&self, target: &str) -> Result<PathBuf, String> {
        let recorded = PathBuf::from(target);
        if recorded.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
            return Err(format!("`{target}` is now a symbolic link"));
        }
        let resolved = self.guard.writable(target)?;
        match same_path(&resolved, &recorded) {
            true => Ok(recorded),
            false => Err(format!("`{target}` now leads somewhere else")),
        }
    }

    /// The path as a person knows it.
    pub fn shown(&self, target: &str) -> String {
        Path::new(target)
            .strip_prefix(self.guard.root())
            .map_or_else(
                |_| target.to_string(),
                |p| p.to_string_lossy().replace('\\', "/"),
            )
    }

    pub fn frames(
        &self,
        connection: &Connection,
        filter: &str,
        value: &str,
    ) -> Result<Vec<Frame>, WalError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM undo_frames WHERE workspace_id = ?1 AND {filter} \
             ORDER BY seq DESC"
        );
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params![self.workspace, value], Frame::read)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn frame(&self, connection: &Connection, seq: i64) -> Result<Option<Frame>, WalError> {
        let sql = format!("SELECT {COLUMNS} FROM undo_frames WHERE workspace_id = ?1 AND seq = ?2");
        Ok(connection
            .query_row(&sql, params![self.workspace, seq], Frame::read)
            .optional()?)
    }

    /// Blobs some frame may still be restored from, in every workspace that
    /// shares this database.
    fn referenced(&self, connection: &Connection) -> Result<BTreeSet<String>, WalError> {
        let mut statement = connection.prepare(
            "SELECT before_blob_hash FROM undo_frames
             WHERE before_blob_hash IS NOT NULL AND status != 'ROLLED_BACK'
               AND (reversible = 1 OR status = 'PENDING') AND created_ms >= ?1",
        )?;
        let cutoff = i64::try_from(self.cutoff()).unwrap_or(i64::MAX);
        let rows = statement.query_map([cutoff], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn receipt(&self, info: &CallInfo, detail: String) -> Event {
        Event {
            timestamp_ms: now_ms(),
            session_id: info.session_id.clone(),
            client_id: info.client_id.clone(),
            tool: Some(info.tool.clone()),
            decision: Decision::Allow,
            taint: info.taint,
            request_sha256: info.request_sha256.clone(),
            detail,
        }
    }

    fn undo_info(&self, info: &CallInfo, wal_id: &str) -> UndoInfo {
        UndoInfo {
            workspace: self.workspace.clone(),
            server: info.server.clone(),
            lane: info.lane.as_str().into(),
            wal_id: Some(wal_id.to_string()),
            ..UndoInfo::default()
        }
    }

    fn prepare(
        &self,
        connection: &mut Connection,
        keypair: &Keypair,
        info: CallInfo,
        plan: &Plan,
    ) -> Result<Prepared, WalError> {
        // Held while blobs are written, so that nobody prunes them before the
        // frames that need them are stored.
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let wal_id = random_hex::<16>().map_err(io::Error::other)?;
        struct Before {
            target: Option<String>,
            blob: Option<String>,
            existed: Option<bool>,
            mode: Option<u32>,
        }
        let mut befores = Vec::new();
        let mut inverse = None;
        match plan {
            Plan::External(call) => {
                inverse = Some(serde_json::to_string(call)?);
                befores.push(Before {
                    target: None,
                    blob: None,
                    existed: None,
                    mode: None,
                });
            }
            Plan::Files(targets) => {
                let mut referenced = self.referenced(&transaction)?;
                for (path, existing) in self.examine(targets)? {
                    let (mut blob, mut mode) = (None, None);
                    if let Some(metadata) = &existing
                        && metadata.is_file()
                    {
                        let hash = self.blobs.put(&self.blobs.read(&path)?, &referenced)?;
                        referenced.insert(hash.clone());
                        blob = Some(hash);
                        mode = Some(file_mode(metadata));
                    }
                    befores.push(Before {
                        target: Some(path.to_string_lossy().into_owned()),
                        blob,
                        existed: Some(existing.is_some()),
                        mode,
                    });
                }
            }
        }
        let mut undo = self.undo_info(&info, &wal_id);
        undo.before_hash = befores.first().and_then(|b| {
            b.existed.map(|existed| match (&b.blob, existed) {
                (Some(blob), _) => blob.clone(),
                (None, true) => DIRECTORY.into(),
                (None, false) => DELETED.into(),
            })
        });
        let event = self.receipt(&info, info.detail.clone());
        let receipt = append_in(&transaction, keypair, event, Some(undo))?;
        for before in befores {
            transaction.execute(
                "INSERT INTO undo_frames (wal_id, receipt_id, workspace_id, session_id, server,
                     lane, tool_name, target_path, before_blob_hash, before_existed,
                     before_mode, compensator_json, status, created_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'PENDING', ?13)",
                params![
                    wal_id,
                    receipt.hash,
                    self.workspace,
                    info.session_id,
                    info.server,
                    info.lane.as_str(),
                    info.tool,
                    before.target,
                    before.blob,
                    before.existed,
                    before.mode,
                    inverse,
                    i64::try_from(now_ms()).unwrap_or(i64::MAX),
                ],
            )?;
        }
        transaction.commit()?;
        Ok(Prepared {
            wal_id,
            receipt_id: receipt.hash,
            info,
        })
    }

    /// Every target resolved and checked, with what is there now.
    fn examine(
        &self,
        targets: &[Target],
    ) -> Result<Vec<(PathBuf, Option<std::fs::Metadata>)>, WalError> {
        let mut found: Vec<(PathBuf, Option<std::fs::Metadata>)> = Vec::new();
        for target in targets {
            let path = self.resolve(&target.path)?;
            let cannot = |reason: String| WalError::Unsnapshotable {
                path: target.path.clone(),
                reason,
            };
            if found.iter().any(|(seen, _)| same_path(seen, &path)) {
                return Err(cannot("it is both ends of a move".into()));
            }
            let existing = match path.symlink_metadata() {
                Ok(metadata) => Some(metadata),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
            if let Some(metadata) = &existing {
                if metadata.is_dir() {
                    if target.role != Role::Mkdir {
                        return Err(cannot("it is a folder".into()));
                    }
                } else if !metadata.is_file() || target.role == Role::Mkdir {
                    return Err(cannot("it is not what the tool expects".into()));
                } else if metadata.len() > self.blobs.max_file() {
                    return Err(cannot(format!(
                        "it is {} bytes, over max_snapshot_bytes ({})",
                        metadata.len(),
                        self.blobs.max_file()
                    )));
                }
            }
            found.push((path, existing));
        }
        Ok(found)
    }

    fn commit(
        &self,
        connection: &mut Connection,
        keypair: &Keypair,
        prepared: &Prepared,
        response: &Response,
    ) -> Result<Committed, WalError> {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut frames = self.frames(&transaction, "wal_id = ?2", &prepared.wal_id)?;
        frames.reverse();
        let mut status = match response.failed {
            true => Status::Failed,
            false => Status::Committed,
        };
        let mut reversible = false;
        let mut note = None;
        let (mut before_hash, mut after_hash) = (None, None);
        for frame in &frames {
            let mut inverse = frame.inverse.clone();
            let (after, undoable) = match (&frame.target, &frame.inverse) {
                (Some(target), _) => {
                    let after = conflict::state_of(Path::new(target))?;
                    let changed = after != frame.before() && after != conflict::OTHER;
                    before_hash.get_or_insert_with(|| frame.before());
                    after_hash.get_or_insert_with(|| after.clone());
                    (Some(after), changed)
                }
                (None, Some(stored)) if !response.failed => {
                    let mut call: Inverse = serde_json::from_str(stored)?;
                    let captured = call.capture(&response.result);
                    inverse = Some(serde_json::to_string(&call)?);
                    if let Err(error) = &captured {
                        note = Some(error.to_string());
                    }
                    (None, captured.is_ok())
                }
                _ => (None, false),
            };
            reversible |= undoable;
            // An undo that ran first has the last word.
            transaction.execute(
                "UPDATE undo_frames SET after_hash = ?1, compensator_json = ?2, status = ?3,
                     reversible = ?4
                 WHERE seq = ?5 AND status = 'PENDING'",
                params![after, inverse, status.as_str(), undoable, frame.seq],
            )?;
        }
        let mut detail = match response.failed {
            true => "the server reported an error".to_string(),
            false => "completed".to_string(),
        };
        if let Some(note) = note {
            detail = format!("{detail}; no inverse call: {note}");
        }
        let mut undo = self.undo_info(&prepared.info, &prepared.wal_id);
        undo.before_hash = before_hash;
        undo.after_hash = after_hash;
        undo.reversible = reversible;
        undo.outcome = true;
        let event = self.receipt(&prepared.info, detail);
        let receipt = append_in(&transaction, keypair, event, Some(undo))?;
        transaction.execute(
            "UPDATE undo_frames SET commit_receipt_id = ?1 WHERE wal_id = ?2",
            params![receipt.hash, prepared.wal_id],
        )?;
        if frames.iter().any(|f| f.status == Status::RolledBack) {
            status = Status::RolledBack;
        }
        transaction.commit()?;
        Ok(Committed {
            receipt_id: receipt.hash,
            status,
            reversible,
        })
    }

    fn history(
        &self,
        connection: &Connection,
        session: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Entry>, WalError> {
        let mut calls: BTreeMap<String, Vec<Frame>> = BTreeMap::new();
        for frame in self.frames(connection, "?2 = ''", "")? {
            calls
                .entry(frame.receipt_id.clone())
                .or_default()
                .push(frame);
        }
        let cutoff = self.cutoff();
        let mut statement =
            connection.prepare("SELECT body, hash FROM receipts ORDER BY seq DESC")?;
        let mut rows = statement.query([])?;
        let mut entries = Vec::new();
        while entries.len() < limit
            && let Some(row) = rows.next()?
        {
            let body: ReceiptBody = serde_json::from_str(&row.get::<_, String>(0)?)?;
            let hash: String = row.get(1)?;
            let (event, Some(undo)) = (body.event, body.recourse) else {
                continue;
            };
            let Some(tool) = event.tool else { continue };
            if undo.workspace != self.workspace
                || undo.outcome
                || undo.undoes.is_some()
                || session.is_some_and(|s| !event.session_id.starts_with(s))
            {
                continue;
            }
            let frames = calls.get(&hash).map(Vec::as_slice).unwrap_or_default();
            let status = [Status::Conflict, Status::Pending, Status::Failed]
                .into_iter()
                .find(|s| frames.iter().any(|f| f.status == *s))
                .or_else(|| {
                    frames
                        .iter()
                        .find(|f| f.status == Status::Committed)
                        .or_else(|| frames.first())
                        .map(|f| f.status)
                });
            let targets: Vec<String> = frames
                .iter()
                .rev()
                .filter_map(|f| f.target.as_deref().map(|t| self.shown(t)))
                .collect();
            entries.push(Entry {
                receipt_id: hash,
                timestamp_ms: event.timestamp_ms,
                session_id: event.session_id,
                server: undo.server,
                tool,
                lane: undo.lane,
                decision: event.decision,
                status,
                target: (!targets.is_empty()).then(|| targets.join(" -> ")),
                reversible: frames
                    .iter()
                    .any(|f| f.reversible && f.status != Status::RolledBack && !f.expired(cutoff)),
            });
        }
        Ok(entries)
    }
}

fn file_mode(metadata: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        u32::from(metadata.permissions().readonly())
    }
}

/// What keeps one workspace's frames apart from another's in the same database.
pub fn workspace_id(root: &Path) -> String {
    let root = root.to_string_lossy();
    match cfg!(windows) {
        true => sha256_hex(root.to_lowercase().as_bytes()),
        false => sha256_hex(root.as_bytes()),
    }
}

impl Journal {
    /// Creates the table beside the receipts if it is not there yet.
    pub async fn open(
        receipts: ReceiptSender,
        guard: Arc<dyn PathGuard>,
        blobs: BlobStore,
        retention_ms: u64,
    ) -> Result<Self, WalError> {
        receipts
            .run(|connection, _| connection.execute_batch(SCHEMA))
            .await??;
        Ok(Self {
            receipts,
            inner: Arc::new(Inner {
                workspace: workspace_id(guard.root()),
                guard,
                blobs,
                retention_ms,
            }),
        })
    }

    pub fn blobs(&self) -> &BlobStore {
        &self.inner.blobs
    }

    pub fn workspace_id(&self) -> &str {
        &self.inner.workspace
    }

    /// Whether every target can be snapshotted now. Reads the filesystem.
    pub fn inspect(&self, targets: &[Target]) -> Result<(), WalError> {
        self.inner.examine(targets).map(drop)
    }

    pub(crate) async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Inner, &mut Connection, &Keypair) -> Result<T, WalError> + Send + 'static,
    ) -> Result<T, WalError> {
        let inner = Arc::clone(&self.inner);
        self.receipts
            .run(move |connection, keypair| job(&inner, connection, keypair))
            .await?
    }

    /// Snapshots the call and writes its `PENDING` frames and decision receipt.
    pub async fn prepare(&self, info: CallInfo, plan: Plan) -> Result<Prepared, WalError> {
        self.run(move |inner, connection, keypair| inner.prepare(connection, keypair, info, &plan))
            .await
    }

    /// Records what the call left behind, and signs for it.
    pub async fn commit(
        &self,
        prepared: &Prepared,
        response: Response,
    ) -> Result<Committed, WalError> {
        let prepared = prepared.clone();
        self.run(move |inner, connection, keypair| {
            inner.commit(connection, keypair, &prepared, &response)
        })
        .await
    }

    /// The newest tool calls of this workspace, newest first.
    pub async fn history(
        &self,
        session: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Entry>, WalError> {
        let session = session.map(str::to_string);
        self.run(move |inner, connection, _| inner.history(connection, session.as_deref(), limit))
            .await
    }
}
