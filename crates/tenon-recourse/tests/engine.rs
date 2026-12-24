//! The engine on its own: an "agent" that changes real files between `prepare`
//! and `commit`, then rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tenon_protocol::crypto::{KeyRing, Keypair};
use tenon_protocol::receipt::{Decision, ReceiptLog, verify_chain};
use tenon_protocol::store::Scope;
use tenon_protocol::taint::TaintState;
use tenon_recourse::PathGuard;
use tenon_recourse::blast_radius::{BlastRadiusTracker, Footprint};
use tenon_recourse::blobs::{BlobError, BlobStore};
use tenon_recourse::compensator::{self, Inverse};
use tenon_recourse::config::{BlastRadiusSection, CompensatorRule};
use tenon_recourse::lanes::{self, Lane};
use tenon_recourse::rollback::{Call, Executed, Outcome, Request, Selector, rollback};
use tenon_recourse::wal::{CallInfo, Journal, Plan, Response, Status};

struct Guard(PathBuf);

impl PathGuard for Guard {
    fn root(&self) -> &Path {
        &self.0
    }

    fn writable(&self, path: &str) -> Result<PathBuf, String> {
        let joined = self.0.join(path);
        let mut existing = joined.as_path();
        let mut rest = Vec::new();
        while existing.symlink_metadata().is_err() {
            rest.push(existing.file_name().ok_or("no parent")?);
            existing = existing.parent().ok_or("no parent")?;
        }
        let mut resolved = existing.canonicalize().map_err(|e| e.to_string())?;
        resolved.extend(rest.into_iter().rev());
        if !resolved.starts_with(&self.0) {
            return Err("outside the workspace".into());
        }
        if resolved.ends_with(".env") {
            return Err("protected".into());
        }
        Ok(resolved)
    }
}

struct World {
    root: PathBuf,
    state: PathBuf,
    journal: Journal,
    public: tenon_protocol::crypto::PublicKey,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

const DAY: u64 = 24 * 60 * 60 * 1000;

async fn journal_for(log: &ReceiptLog, root: &Path, state: &Path, quota: u64) -> Journal {
    Journal::open(
        log.sender(),
        Arc::new(Guard(root.to_path_buf())),
        BlobStore::new(state.join("blobs"), 1024, quota),
        7 * DAY,
    )
    .await
    .unwrap()
}

async fn world() -> World {
    let workspace = tempfile::tempdir().unwrap();
    let state_dir = tempfile::tempdir().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    let state = state_dir.path().to_path_buf();
    let key = Keypair::generate().unwrap();
    let public = key.public_key();
    let log = ReceiptLog::open(&state.join("receipts.db"), key).unwrap();
    let journal = journal_for(&log, &root, &state, 1 << 20).await;
    World {
        root,
        state,
        journal,
        public,
        _dirs: (workspace, state_dir),
    }
}

fn info(session: &str, tool: &str, lane: Lane) -> CallInfo {
    CallInfo {
        session_id: session.into(),
        client_id: "test".into(),
        server: "mock".into(),
        tool: tool.into(),
        lane,
        taint: TaintState::Clean,
        request_sha256: "0".repeat(64),
        detail: String::new(),
    }
}

fn ok() -> Response {
    Response {
        failed: false,
        result: json!({"content": [{"type": "text", "text": "ok"}]}),
    }
}

impl World {
    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        std::fs::read(self.path(name)).ok()
    }

    /// One `L1` call: snapshot, the change, then the server's answer.
    async fn call(&self, session: &str, tool: &str, args: Value, act: impl FnOnce()) -> String {
        let targets = lanes::fs_targets(tool, &args, false).unwrap();
        let prepared = self
            .journal
            .prepare(info(session, tool, Lane::L1), Plan::Files(targets))
            .await
            .unwrap();
        act();
        self.journal.commit(&prepared, ok()).await.unwrap();
        prepared.receipt_id
    }

    async fn write(&self, session: &str, name: &str, content: &[u8]) -> String {
        let path = self.path(name);
        self.call(session, "write_file", json!({"path": name}), || {
            std::fs::write(path, content).unwrap();
        })
        .await
    }

    async fn delete(&self, session: &str, name: &str) -> String {
        let path = self.path(name);
        self.call(session, "delete_file", json!({"path": name}), || {
            std::fs::remove_file(path).unwrap();
        })
        .await
    }

    async fn undo(&self, selector: Selector, force: bool) -> tenon_recourse::rollback::Report {
        rollback(
            &self.journal,
            Request {
                selector,
                dry_run: false,
                force,
            },
            unreachable_server,
        )
        .await
        .unwrap()
    }

    fn verify_receipts(&self) -> Vec<tenon_protocol::receipt::Receipt> {
        verify_chain(
            &self.state.join("receipts.db"),
            &KeyRing::new(self.public.clone()),
            None,
        )
        .unwrap()
    }
}

async fn unreachable_server(_: Call) -> Executed {
    Executed::Unreachable
}

#[tokio::test(flavor = "multi_thread")]
async fn create_overwrite_and_delete_are_undone_in_lifo_order() {
    let w = world().await;
    let original = [0u8, 159, 146, 150, b'\r', b'\n'];
    std::fs::write(w.path("keep.bin"), original).unwrap();
    w.write("s", "new.txt", b"one").await;
    w.write("s", "new.txt", b"two").await;
    w.write("s", "keep.bin", b"clobbered").await;
    w.delete("s", "new.txt").await;

    let report = w.undo(Selector::Last(1), false).await;
    assert!(report.ok(), "{report:?}");
    assert_eq!(w.read("new.txt").unwrap(), b"two");
    assert_eq!(w.read("keep.bin").unwrap(), b"clobbered");

    let report = w.undo(Selector::Session("s".into()), false).await;
    assert!(report.ok(), "{report:?}");
    assert_eq!(
        w.read("new.txt"),
        None,
        "the file the agent created is gone"
    );
    assert_eq!(w.read("keep.bin").unwrap(), original);
    let kinds: Vec<Decision> = w
        .verify_receipts()
        .iter()
        .map(|r| r.body.event.decision)
        .collect();
    assert_eq!(kinds.iter().filter(|d| **d == Decision::Undo).count(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_manual_edit_is_a_conflict_until_forced() {
    let w = world().await;
    std::fs::write(w.path("a.txt"), "v1").unwrap();
    std::fs::write(w.path("b.txt"), "b1").unwrap();
    w.write("s", "a.txt", b"v2").await;
    w.write("s", "b.txt", b"b2").await;
    std::fs::write(w.path("a.txt"), "typed by a person").unwrap();

    let report = w.undo(Selector::Session("s".into()), false).await;
    assert!(!report.ok());
    let conflict = report
        .items
        .iter()
        .find(|i| i.outcome == Outcome::Conflict)
        .unwrap();
    assert!(conflict.detail.contains("expected"), "{}", conflict.detail);
    assert_ne!(conflict.expected_hash, conflict.current_hash);
    // All or nothing: the file without a conflict was left alone too.
    assert_eq!(w.read("a.txt").unwrap(), b"typed by a person");
    assert_eq!(w.read("b.txt").unwrap(), b"b2");
    let history = w.journal.history(None, 10).await.unwrap();
    assert!(history.iter().any(|e| e.status == Some(Status::Conflict)));

    let report = w.undo(Selector::Session("s".into()), true).await;
    assert!(report.ok(), "{report:?}");
    assert_eq!(w.read("a.txt").unwrap(), b"v1");
    assert_eq!(w.read("b.txt").unwrap(), b"b1");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dry_run_changes_nothing() {
    let w = world().await;
    w.write("s", "a.txt", b"one").await;
    w.write("s", "a.txt", b"two").await;
    let before = w.verify_receipts().len();
    let report = rollback(
        &w.journal,
        Request {
            selector: Selector::Session("s".into()),
            dry_run: true,
            force: false,
        },
        unreachable_server,
    )
    .await
    .unwrap();
    assert!(report.ok(), "{report:?}");
    assert_eq!(report.items.len(), 2);
    assert!(report.items.iter().all(|i| i.outcome == Outcome::Planned));
    assert_eq!(w.read("a.txt").unwrap(), b"two");
    assert_eq!(w.verify_receipts().len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_undo_is_a_no_op_and_another_workspace_sees_nothing() {
    let w = world().await;
    std::fs::write(w.path("a.txt"), "v1").unwrap();
    let receipt = w.write("s", "a.txt", b"v2").await;

    let elsewhere = tempfile::tempdir().unwrap();
    let other_root = elsewhere.path().canonicalize().unwrap();
    let log = ReceiptLog::open(&w.state.join("receipts.db"), Keypair::generate().unwrap()).unwrap();
    let stranger = journal_for(&log, &other_root, &w.state, 1 << 20).await;
    for selector in [
        Selector::Receipt(receipt.clone()),
        Selector::Session("s".into()),
        Selector::Last(5),
    ] {
        let report = rollback(
            &stranger,
            Request {
                selector,
                dry_run: false,
                force: true,
            },
            unreachable_server,
        )
        .await
        .unwrap();
        assert!(report.items.is_empty(), "{report:?}");
    }
    assert!(stranger.history(None, 10).await.unwrap().is_empty());
    assert_eq!(w.read("a.txt").unwrap(), b"v2");

    assert!(w.undo(Selector::Receipt(receipt.clone()), false).await.ok());
    std::fs::write(w.path("a.txt"), "after the undo").unwrap();
    let again = w.undo(Selector::Receipt(receipt), true).await;
    assert!(again.ok(), "{again:?}");
    assert_eq!(again.items[0].outcome, Outcome::AlreadyRolledBack);
    assert_eq!(w.read("a.txt").unwrap(), b"after the undo");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_move_and_a_new_directory_are_undone() {
    let w = world().await;
    std::fs::write(w.path("from.txt"), "moved").unwrap();
    std::fs::write(w.path("to.txt"), "overwritten").unwrap();
    let dir = w.path("fresh");
    w.call("s", "create_directory", json!({"path": "fresh"}), || {
        std::fs::create_dir(dir).unwrap();
    })
    .await;
    let (from, to) = (w.path("from.txt"), w.path("to.txt"));
    let args = json!({"source": "from.txt", "destination": "to.txt"});
    w.call("s", "move_file", args, || {
        std::fs::rename(from, to).unwrap();
    })
    .await;

    let report = w.undo(Selector::Session("s".into()), false).await;
    assert!(report.ok(), "{report:?}");
    assert_eq!(w.read("from.txt").unwrap(), b"moved");
    assert_eq!(w.read("to.txt").unwrap(), b"overwritten");
    assert!(!w.path("fresh").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_protected_or_outside_target_is_never_snapshotted() {
    let w = world().await;
    std::fs::write(w.path(".env"), "SECRET=1").unwrap();
    for path in [".env", "../outside.txt"] {
        let targets = lanes::fs_targets("write_file", &json!({"path": path}), false).unwrap();
        assert!(w.journal.inspect(&targets).is_err(), "{path}");
        let prepared = w
            .journal
            .prepare(info("s", "write_file", Lane::L1), Plan::Files(targets))
            .await;
        assert!(prepared.is_err(), "{path}");
    }
    assert_eq!(w.journal.blobs().usage().unwrap(), 0);
    assert!(w.journal.history(None, 10).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_too_large_to_snapshot_is_refused() {
    let w = world().await;
    std::fs::write(w.path("big.bin"), vec![7u8; 4096]).unwrap();
    let targets = lanes::fs_targets("write_file", &json!({"path": "big.bin"}), false).unwrap();
    let reason = w.journal.inspect(&targets).unwrap_err().to_string();
    assert!(reason.contains("max_snapshot_bytes"), "{reason}");
    assert_eq!(w.journal.blobs().usage().unwrap(), 0);
}

#[test]
fn the_blob_quota_prunes_only_what_nothing_refers_to() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::new(dir.path().join("blobs"), 64, 100);
    let kept = store.put(&[1u8; 40], &BTreeSet::new()).unwrap();
    let loose = store.put(&[2u8; 40], &BTreeSet::new()).unwrap();
    let wanted = BTreeSet::from([kept.clone()]);
    let next = store.put(&[3u8; 40], &wanted).unwrap();
    assert_eq!(store.get(&kept).unwrap(), [1u8; 40]);
    assert!(store.get(&loose).is_err(), "the loose blob was pruned");
    let full = store.put(&[4u8; 40], &BTreeSet::from([kept, next.clone()]));
    assert!(matches!(full, Err(BlobError::QuotaFull { .. })), "{full:?}");
    let big = store.put(&[5u8; 65], &BTreeSet::new());
    assert!(matches!(big, Err(BlobError::TooLarge { .. })), "{big:?}");
    std::fs::write(dir.path().join("blobs").join(&next), "tampered").unwrap();
    assert!(store.get(&next).is_err());
}

#[cfg(unix)]
#[test]
fn blobs_are_readable_by_their_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::new(dir.path().join("blobs"), 64, 100);
    let hash = store.put(b"secret", &BTreeSet::new()).unwrap();
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(dir.path().join("blobs")), 0o700);
    assert_eq!(mode(dir.path().join("blobs").join(hash)), 0o600);
}

#[test]
fn lanes_follow_the_tool_its_arguments_and_the_overrides() {
    let none = BTreeMap::new();
    let lane = |tool: &str, args: Value, scope, compensated| {
        lanes::classify(tool, &args, scope, &none, compensated)
    };
    let write = json!({"path": "a", "content": "x"});
    assert_eq!(lane("read_file", json!({}), Scope::Read, false), Lane::L0);
    assert_eq!(
        lane("write_file", write.clone(), Scope::Write, false),
        Lane::L1
    );
    assert_eq!(
        lane("writeFile", write.clone(), Scope::Write, false),
        Lane::L1
    );
    assert_eq!(
        lane("create_issue", json!({}), Scope::Write, true),
        Lane::L2
    );
    // Unclassified side effects are irreversible until somebody says otherwise.
    for (tool, args, scope) in [
        ("write_record", json!({"path": "a"}), Scope::Write),
        (
            "write_file",
            json!({"owner": "o", "repo": "r", "path": "a"}),
            Scope::Write,
        ),
        ("write_file", json!({"content": "x"}), Scope::Write),
        (
            "write_file",
            json!({"path": "a", "file_path": "b"}),
            Scope::Write,
        ),
        ("github.write_file", write.clone(), Scope::Write),
        ("run_shell", json!({"command": "ls"}), Scope::Shell),
        ("send_email", json!({}), Scope::Network),
        ("write_file", write.clone(), Scope::Network),
    ] {
        assert_eq!(
            lane(tool, args.clone(), scope, false),
            Lane::L3,
            "{tool} {args}"
        );
    }
    let overrides = BTreeMap::from([("run_tests".to_string(), Lane::L0)]);
    assert_eq!(
        lanes::classify("run_tests", &json!({}), Scope::Shell, &overrides, false),
        Lane::L0
    );
    for (lane, tainted) in [
        (Lane::L1, Lane::L3),
        (Lane::L2, Lane::L3),
        (Lane::L0, Lane::L0),
    ] {
        assert_eq!(lanes::escalate(lane, TaintState::Tainted), tainted);
        assert_eq!(lanes::escalate(lane, TaintState::Clean), lane);
    }
}

#[test]
fn the_blast_radius_counts_files_deletes_writes_and_external_calls() {
    let limits = BlastRadiusSection {
        max_files_modified: 2,
        max_deletes: 1,
        max_writes: 4,
        max_external_calls: 1,
        ..BlastRadiusSection::default()
    };
    let mut tracker = BlastRadiusTracker::new(limits);
    let file = |name: &str| Footprint {
        files: BTreeSet::from([name.to_string()]),
        write: true,
        ..Footprint::default()
    };
    for name in ["a", "a", "b"] {
        tracker.check(&file(name)).unwrap();
        tracker.record(&file(name));
    }
    let third = tracker.check(&file("c")).unwrap_err();
    assert_eq!(third.limit, "max_files_modified");
    let delete = Footprint {
        delete: true,
        write: true,
        ..Footprint::default()
    };
    tracker.check(&delete).unwrap();
    tracker.record(&delete);
    assert_eq!(tracker.check(&delete).unwrap_err().limit, "max_deletes");
    assert_eq!(tracker.check(&file("a")).unwrap_err().limit, "max_writes");
    let external = Footprint {
        external: true,
        ..Footprint::default()
    };
    tracker.check(&external).unwrap();
    tracker.record(&external);
    assert_eq!(
        tracker.check(&external).unwrap_err().limit,
        "max_external_calls"
    );
    // Reads cost nothing.
    tracker.check(&Footprint::default()).unwrap();
}

fn rule() -> CompensatorRule {
    toml::from_str(
        r#"
        tool = "create_issue"
        inverse_tool = "close_issue"
        capture = { id = "/id", repo = "args:/repo" }
        arg_template = { id = "{id}", note = "undo {id} in {repo}", state = "closed" }
        "#,
    )
    .unwrap()
}

#[test]
fn captures_come_from_the_result_and_the_arguments() {
    let args = json!({"repo": "r", "token": "hunter2", "title": "t"});
    let mut inverse = Inverse::new(&rule(), &args);
    assert_eq!(inverse.args["token"], "[redacted]");
    for result in [
        json!({"id": "iss_42"}),
        json!({"structuredContent": {"id": "iss_42"}}),
        json!({"content": [{"type": "text", "text": "{\"id\": \"iss_42\"}"}]}),
    ] {
        assert!(
            compensator::render(&inverse).is_err(),
            "nothing captured yet"
        );
        let mut found = inverse.clone();
        found.capture(&result).unwrap();
        assert_eq!(
            compensator::render(&found).unwrap(),
            json!({"id": "iss_42", "note": "undo iss_42 in r", "state": "closed"})
        );
    }
    let missing = inverse.capture(&json!({"content": []}));
    assert!(missing.is_err());
    assert!(compensator::render(&inverse).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_compensator_runs_the_inverse_call_once() {
    let w = world().await;
    let args = json!({"repo": "r"});
    let plan = Plan::External(Inverse::new(&rule(), &args));
    let prepared = w
        .journal
        .prepare(info("s", "create_issue", Lane::L2), plan)
        .await
        .unwrap();
    let response = Response {
        failed: false,
        result: json!({"content": [{"type": "text", "text": "{\"id\": \"iss_42\"}"}]}),
    };
    let committed = w.journal.commit(&prepared, response).await.unwrap();
    assert!(committed.reversible);

    // Offline: the call is shown and the frame stays.
    let report = w.undo(Selector::Session("s".into()), false).await;
    assert_eq!(report.items[0].outcome, Outcome::Planned);
    assert!(!report.ok(), "nothing was undone, and that must be said");
    let call = report.items[0].call.clone().unwrap();
    assert_eq!(call.tool, "close_issue");
    assert_eq!(call.arguments["id"], "iss_42");

    let made = Arc::new(Mutex::new(Vec::new()));
    let run = async |fail: bool| {
        let made = Arc::clone(&made);
        rollback(
            &w.journal,
            Request {
                selector: Selector::Session("s".into()),
                dry_run: false,
                force: false,
            },
            move |call: Call| {
                let made = Arc::clone(&made);
                async move {
                    made.lock().unwrap().push(call);
                    match fail {
                        true => Executed::Failed("the server said no".into()),
                        false => Executed::Done,
                    }
                }
            },
        )
        .await
        .unwrap()
    };
    assert_eq!(run(true).await.items[0].outcome, Outcome::Failed);
    assert_eq!(run(false).await.items[0].outcome, Outcome::RolledBack);
    assert_eq!(
        run(false).await.items[0].outcome,
        Outcome::AlreadyRolledBack
    );
    assert_eq!(made.lock().unwrap().len(), 2);
    let call = &made.lock().unwrap()[1];
    assert_eq!(
        (call.server.as_str(), call.tool.as_str()),
        ("mock", "close_issue")
    );
}

#[test]
fn the_first_snapshot_keeps_the_state_folder_out_of_git() {
    let dir = tempfile::tempdir().unwrap();
    let store = BlobStore::new(dir.path().join(".tenon").join("blobs"), 1024, 4096);
    store.put(b"secret", &BTreeSet::new()).unwrap();
    let ignore = dir.path().join(".tenon").join(".gitignore");
    assert_eq!(std::fs::read_to_string(ignore).unwrap(), "*\n");
}
