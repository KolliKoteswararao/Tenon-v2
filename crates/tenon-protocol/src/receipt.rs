//! Hash-chained, Ed25519-signed decision receipts in SQLite (WAL). One actor
//! owns the connection, so receipts are chained strictly in order.
//!
//! The chain exposes edits, reordering and gaps. It cannot by itself expose
//! removal of the newest rows: keep the head hash elsewhere and pass it to
//! [`verify_chain`] to detect that.

use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::canonical::{sha256_hex, to_canonical_string};
use crate::crypto::{KeyRing, Keypair};
use crate::taint::TaintState;

const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);
const QUEUE_DEPTH: usize = 1024;
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS receipts (
    seq        INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL,
    body       TEXT NOT NULL,
    hash       TEXT NOT NULL UNIQUE,
    kid        TEXT NOT NULL,
    signature  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS receipts_session ON receipts (session_id, seq);
";

#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    #[error("receipt database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("receipt encoding error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("receipt database is not in WAL mode (got `{0}`)")]
    NotWal(String),
    #[error("receipt writer has stopped")]
    Closed,
    #[error("receipt chain broken at seq {seq}: {problem}")]
    BrokenChain { seq: u64, problem: &'static str },
    #[error("receipt chain does not end at the expected head")]
    HeadMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Decision {
    Allow,
    Block,
    Hold,
    Rst,
}

/// What a caller reports; the actor adds position, chaining and signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub timestamp_ms: u64,
    pub session_id: String,
    pub client_id: String,
    pub tool: Option<String>,
    pub decision: Decision,
    pub taint: TaintState,
    /// SHA-256 of the request; arguments themselves are not stored.
    pub request_sha256: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptBody {
    pub seq: u64,
    pub prev_hash: String,
    pub event: Event,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub body: ReceiptBody,
    pub hash: String,
    pub kid: String,
    pub signature: String,
}

fn signed_message(hash: &str) -> Vec<u8> {
    format!("tenon/v1/receipt\0{hash}").into_bytes()
}

fn body_hash(body_json: &str) -> String {
    sha256_hex(format!("tenon/v1/receipt-body\0{body_json}").as_bytes())
}

enum Command {
    Append(Event, oneshot::Sender<Result<Receipt, ReceiptError>>),
}

/// Handle to the writer. The thread ends once every handle is gone.
#[derive(Clone)]
pub struct ReceiptSender {
    commands: mpsc::Sender<Command>,
}

impl ReceiptSender {
    /// Resolves once the receipt is committed.
    pub async fn append(&self, event: Event) -> Result<Receipt, ReceiptError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::Append(event, reply))
            .await
            .map_err(|_| ReceiptError::Closed)?;
        result.await.map_err(|_| ReceiptError::Closed)?
    }
}

pub struct ReceiptLog {
    sender: ReceiptSender,
    writer: JoinHandle<()>,
    path: PathBuf,
}

impl ReceiptLog {
    /// Opens or creates the database and starts the writer. SQLite work runs on
    /// its own thread so it never stalls the async runtime.
    pub fn open(path: &Path, keypair: Keypair) -> Result<Self, ReceiptError> {
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(BUSY_TIMEOUT)?;
        let mode: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(ReceiptError::NotWal(mode));
        }
        connection.execute_batch("PRAGMA synchronous = FULL;")?;
        connection.execute_batch(SCHEMA)?;

        let (commands, mut queue) = mpsc::channel(QUEUE_DEPTH);
        let writer = std::thread::Builder::new()
            .name("tenon-receipts".into())
            .spawn(move || {
                while let Some(Command::Append(event, reply)) = queue.blocking_recv() {
                    // A caller that stopped waiting still gets its receipt stored.
                    let _ = reply.send(append(&mut connection, &keypair, event));
                }
            })
            .map_err(|_| ReceiptError::Closed)?;
        Ok(Self {
            sender: ReceiptSender { commands },
            writer,
            path: path.to_path_buf(),
        })
    }

    pub fn sender(&self) -> ReceiptSender {
        self.sender.clone()
    }

    pub async fn append(&self, event: Event) -> Result<Receipt, ReceiptError> {
        self.sender.append(event).await
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Flushes and stops the writer. Drop all [`ReceiptSender`] clones first,
    /// or this waits for them.
    pub fn close(self) -> Result<(), ReceiptError> {
        drop(self.sender);
        self.writer.join().map_err(|_| ReceiptError::Closed)
    }
}

fn append(
    connection: &mut Connection,
    keypair: &Keypair,
    event: Event,
) -> Result<Receipt, ReceiptError> {
    // IMMEDIATE takes the write lock before the head is read, so a second
    // process sharing the file cannot fork the chain.
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let head: Option<(i64, String)> = transaction
        .query_row(
            "SELECT seq, hash FROM receipts ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let (last_seq, prev_hash) = head.unwrap_or((0, GENESIS_HASH.to_string()));
    let (receipt, body_json) = seal(keypair, last_seq.unsigned_abs() + 1, prev_hash, event)?;
    transaction.execute(
        "INSERT INTO receipts (seq, session_id, body, hash, kid, signature)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            last_seq + 1,
            receipt.body.event.session_id,
            body_json,
            receipt.hash,
            receipt.kid,
            receipt.signature
        ],
    )?;
    transaction.commit()?;
    Ok(receipt)
}

/// Chains and signs one event without storing it: [`ReceiptLog`] stores what
/// this returns, and a simulation keeps it in memory only. The second value is
/// the canonical body the hash covers.
pub fn seal(
    keypair: &Keypair,
    seq: u64,
    prev_hash: String,
    event: Event,
) -> Result<(Receipt, String), ReceiptError> {
    let body = ReceiptBody {
        seq,
        prev_hash,
        event,
    };
    let body_json = to_canonical_string(&body)?;
    let hash = body_hash(&body_json);
    let signature = keypair.sign_bytes(&signed_message(&hash));
    let receipt = Receipt {
        body,
        hash,
        kid: keypair.kid().to_string(),
        signature,
    };
    Ok((receipt, body_json))
}

/// Re-checks every receipt from genesis and returns them in order.
///
/// Signatures are checked against the key's standing at the time the receipt
/// was made, so neither rotation nor revocation invalidates earlier history.
/// That time is written by the signer: after a key theft, only `expected_head`
/// shows that backdated receipts were not added or substituted.
pub fn verify_chain(
    path: &Path,
    keys: &KeyRing,
    expected_head: Option<&str>,
) -> Result<Vec<Receipt>, ReceiptError> {
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    let mut statement = connection
        .prepare("SELECT seq, session_id, body, hash, kid, signature FROM receipts ORDER BY seq")?;
    let mut rows = statement.query([])?;
    let mut chain: Vec<Receipt> = Vec::new();
    let mut previous = GENESIS_HASH.to_string();
    while let Some(row) = rows.next()? {
        let seq = row.get::<_, i64>(0)?.unsigned_abs();
        let session_id: String = row.get(1)?;
        let body_json: String = row.get(2)?;
        let hash: String = row.get(3)?;
        let kid: String = row.get(4)?;
        let signature: String = row.get(5)?;
        let broken = |problem| ReceiptError::BrokenChain { seq, problem };

        if seq != chain.len() as u64 + 1 {
            return Err(broken("sequence gap"));
        }
        if body_hash(&body_json) != hash {
            return Err(broken("body does not match its hash"));
        }
        let body: ReceiptBody = serde_json::from_str(&body_json)?;
        if body.seq != seq || body.event.session_id != session_id {
            return Err(broken("indexed columns disagree with the body"));
        }
        if body.prev_hash != previous {
            return Err(broken("previous hash does not match"));
        }
        keys.key_for_history(&kid, body.event.timestamp_ms)
            .and_then(|key| key.verify_bytes(&signed_message(&hash), &signature))
            .map_err(|_| broken("signature is not valid for a trusted key"))?;
        previous = hash.clone();
        chain.push(Receipt {
            body,
            hash,
            kid,
            signature,
        });
    }
    if expected_head.is_some_and(|head| head != previous) {
        return Err(ReceiptError::HeadMismatch);
    }
    Ok(chain)
}
