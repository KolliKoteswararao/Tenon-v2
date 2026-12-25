use std::path::Path;

use rusqlite::Connection;
use tenon_protocol::crypto::{KeyRing, Keypair};
use tenon_protocol::receipt::*;
use tenon_protocol::taint::TaintState;

fn event(n: u64) -> Event {
    Event {
        timestamp_ms: 1_000 + n,
        session_id: format!("s{}", n % 3),
        client_id: "laptop-1".into(),
        tool: Some("write_file".into()),
        decision: Decision::Block,
        taint: TaintState::Tainted,
        request_sha256: "00".repeat(32),
        detail: format!("event {n}"),
    }
}

fn keypair() -> Keypair {
    Keypair::from_secret_bytes([7; 32])
}

fn ring() -> KeyRing {
    KeyRing::new(keypair().public_key())
}

async fn write(path: &Path, count: u64) -> Vec<Receipt> {
    let log = ReceiptLog::open(path, keypair()).unwrap();
    let mut receipts = Vec::new();
    for n in 0..count {
        receipts.push(log.append(event(n)).await.unwrap());
    }
    log.close().unwrap();
    receipts
}

/// Two proxies starting together on a new project: while one is writing the
/// new file, SQLite refuses the other's switch to WAL without waiting.
#[test]
fn a_new_database_someone_else_is_writing_is_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipts.db");
    let other = Connection::open(&path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        other.execute_batch("COMMIT").unwrap();
    });
    ReceiptLog::open(&path, keypair()).unwrap();
    release.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_form_one_unbroken_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipts.db");
    let log = ReceiptLog::open(&path, keypair()).unwrap();
    let tasks: Vec<_> = (0..300)
        .map(|n| {
            let sender = log.sender();
            tokio::spawn(async move { sender.append(event(n)).await.unwrap() })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    log.close().unwrap();
    let chain = verify_chain(&path, &ring(), None).unwrap();
    assert_eq!(chain.len(), 300);
    assert_eq!(chain[0].body.prev_hash, GENESIS_HASH);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_writers_on_one_file_cannot_fork_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipts.db");
    let a = ReceiptLog::open(&path, keypair()).unwrap();
    let b = ReceiptLog::open(&path, keypair()).unwrap();
    let tasks: Vec<_> = (0..100)
        .map(|n| {
            let sender = if n % 2 == 0 { a.sender() } else { b.sender() };
            tokio::spawn(async move { sender.append(event(n)).await.unwrap() })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    a.close().unwrap();
    b.close().unwrap();
    assert_eq!(verify_chain(&path, &ring(), None).unwrap().len(), 100);
}

#[tokio::test]
async fn chain_resumes_after_reopen_and_database_is_wal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipts.db");
    let first = write(&path, 2).await;
    let second = write(&path, 1).await;
    assert_eq!(second[0].body.seq, 3);
    assert_eq!(second[0].body.prev_hash, first[1].hash);
    let mode: String = Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

async fn tampered(sql: &str) -> ReceiptError {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipts.db");
    write(&path, 4).await;
    Connection::open(&path).unwrap().execute_batch(sql).unwrap();
    verify_chain(&path, &ring(), None).unwrap_err()
}

#[tokio::test]
async fn edits_deletions_and_forged_signatures_are_detected() {
    for sql in [
        "UPDATE receipts SET body = replace(body, '\"BLOCK\"', '\"ALLOW\"') WHERE seq = 2",
        "DELETE FROM receipts WHERE seq = 2",
        "UPDATE receipts SET signature = (SELECT signature FROM receipts WHERE seq = 1) WHERE seq = 2",
        "UPDATE receipts SET session_id = 'elsewhere' WHERE seq = 2",
    ] {
        assert!(
            matches!(tampered(sql).await, ReceiptError::BrokenChain { .. }),
            "{sql}"
        );
    }
}

#[tokio::test]
async fn untrusted_signer_and_truncated_tail_are_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipts.db");
    let receipts = write(&path, 3).await;
    let stranger = KeyRing::new(Keypair::generate().unwrap().public_key());
    assert!(verify_chain(&path, &stranger, None).is_err());

    let head = receipts[2].hash.clone();
    verify_chain(&path, &ring(), Some(&head)).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch("DELETE FROM receipts WHERE seq = 3")
        .unwrap();
    assert!(matches!(
        verify_chain(&path, &ring(), Some(&head)),
        Err(ReceiptError::HeadMismatch)
    ));
}

#[tokio::test]
async fn rotated_signing_key_does_not_invalidate_history() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipts.db");
    write(&path, 2).await;
    let mut keys = ring();
    keys.rotate(Keypair::generate().unwrap().public_key(), 10_000, 0);
    assert_eq!(verify_chain(&path, &keys, None).unwrap().len(), 2);
}

#[tokio::test]
async fn a_validly_signed_receipt_from_another_log_cannot_be_spliced_in() {
    let dir = tempfile::tempdir().unwrap();
    let (ours, theirs) = (dir.path().join("a.db"), dir.path().join("b.db"));
    write(&ours, 3).await;
    let log = ReceiptLog::open(&theirs, keypair()).unwrap();
    for n in 10..13 {
        log.append(event(n)).await.unwrap();
    }
    log.close().unwrap();

    let connection = Connection::open(&ours).unwrap();
    connection
        .execute("ATTACH DATABASE ?1 AS other", [theirs.to_str().unwrap()])
        .unwrap();
    connection
        .execute_batch(
            "DELETE FROM receipts WHERE seq = 3;
             INSERT INTO receipts SELECT * FROM other.receipts WHERE seq = 3;",
        )
        .unwrap();
    assert!(matches!(
        verify_chain(&ours, &ring(), None),
        Err(ReceiptError::BrokenChain { seq: 3, .. })
    ));
}

#[tokio::test]
async fn revoked_key_still_verifies_history_but_nothing_signed_after() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("receipts.db");
    write(&path, 3).await; // timestamps 1000, 1001, 1002
    let kid = keypair().kid().to_string();

    let mut keys = ring();
    keys.revoke(&kid, 1_003);
    assert_eq!(verify_chain(&path, &keys, None).unwrap().len(), 3);
    // A later second revocation must not widen what is trusted.
    let mut keys = ring();
    keys.revoke(&kid, 1_002);
    keys.revoke(&kid, 9_999);
    assert!(matches!(
        verify_chain(&path, &keys, None),
        Err(ReceiptError::BrokenChain { seq: 3, .. })
    ));
    // Live verification refuses a revoked key whatever time is claimed.
    assert!(keys.key_for(&kid, 0).is_err());
}

#[test]
fn revoking_a_retired_key_does_not_extend_its_history() {
    let key = keypair();
    let mut keys = ring();
    keys.rotate(Keypair::generate().unwrap().public_key(), 1_000, 500);
    keys.revoke(key.kid(), 50_000);
    assert!(keys.key_for_history(key.kid(), 1_500).is_ok());
    assert!(keys.key_for_history(key.kid(), 1_501).is_err());
}
