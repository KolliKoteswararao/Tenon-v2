use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tenon_protocol::canonical::{sha256_hex, to_canonical_string};
use tenon_protocol::crypto::{Keypair, PublicKey};
use tenon_protocol::lock::{DriftMode, DriftVerdict, LockError, McpLock};
use tenon_protocol::quota::TokenBucket;
use tenon_protocol::replay::{ReplayError, ReplayWindow};
use tenon_protocol::sanitize::{sanitize_value, strip_hidden};
use tenon_protocol::taint::{OrderingBarrier, TaintBarrier, TaintState};
use tokio::time::timeout;

#[test]
fn canonical_json_ignores_key_order() {
    let a =
        serde_json::from_str::<serde_json::Value>(r#"{"b":[1,{"d":2,"c":"é"}],"a":null}"#).unwrap();
    assert_eq!(
        to_canonical_string(&a).unwrap(),
        r#"{"a":null,"b":[1,{"c":"é","d":2}]}"#
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn ed25519_matches_rfc8032_test_1() {
    let key = Keypair::from_secret_hex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )
    .unwrap();
    assert_eq!(
        key.public_key().to_hex(),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let signature = key.sign_bytes(b"");
    assert_eq!(
        signature,
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    let public = PublicKey::from_hex(&key.public_key().to_hex()).unwrap();
    public.verify_bytes(b"", &signature).unwrap();
    assert!(public.verify_bytes(b"x", &signature).is_err());
    assert!(!format!("{key:?}").contains(&key.secret_hex()));
}

#[test]
fn replay_window_accepts_out_of_order_once() {
    let mut window = ReplayWindow::default();
    assert_eq!(window.check_and_set(0), Err(ReplayError::Zero));
    for seq in [5, 3, 4, 1, 2] {
        window.check_and_set(seq).unwrap();
    }
    assert_eq!(window.check_and_set(3), Err(ReplayError::Duplicate(3)));
    window.check_and_set(100).unwrap();
    // 37 is the oldest slot still inside the window, 36 is just outside.
    window.check_and_set(37).unwrap();
    assert_eq!(window.check_and_set(36), Err(ReplayError::TooOld(36)));
    window.check_and_set(u64::MAX).unwrap();
    assert_eq!(window.check_and_set(100), Err(ReplayError::TooOld(100)));
}

#[test]
fn token_bucket_refills_exactly_and_ignores_clock_rollback() {
    let mut bucket = TokenBucket::new(10, 1_000);
    for _ in 0..10 {
        bucket.reserve(1_000).unwrap();
    }
    assert_eq!(bucket.reserve(1_000).unwrap_err().retry_after_ms, 6_000);
    assert!(bucket.reserve(0).is_err());
    assert!(bucket.reserve(6_999).is_err());
    bucket.reserve(7_000).unwrap();
    assert!(bucket.reserve(7_000).is_err());
}

fn tool(name: &str, description: &str) -> serde_json::Value {
    json!({"name": name, "description": description, "inputSchema": {"type": "object"}})
}

#[test]
fn lock_reports_what_drifted() {
    let pinned = McpLock::from_tools(&[tool("a", "one"), tool("b", "two")]).unwrap();
    let live = McpLock::from_tools(&[tool("a", "one!"), tool("c", "three")]).unwrap();
    let diff = pinned.diff(&live);
    assert_eq!(diff.added, ["c"]);
    assert_eq!(diff.removed, ["b"]);
    assert_eq!(diff.changed[0].fields, ["description"]);
    assert!(matches!(
        pinned.evaluate(&live, DriftMode::Quarantine),
        DriftVerdict::Quarantine(set) if set.len() == 2
    ));

    let only_removed = McpLock::from_tools(&[tool("a", "one")]).unwrap();
    assert_eq!(
        pinned.evaluate(&only_removed, DriftMode::Quarantine),
        DriftVerdict::Clean
    );
    assert!(matches!(
        pinned.evaluate(&only_removed, DriftMode::Strict),
        DriftVerdict::Reset(_)
    ));
}

#[test]
fn hidden_characters_are_stripped_from_output_but_still_change_the_hash() {
    let clean = McpLock::from_tools(&[tool("a", "Read")]).unwrap();
    let smuggled = "Re\u{200B}ad\u{E0041}\u{202E}";
    let dirty = McpLock::from_tools(&[tool("a", smuggled)]).unwrap();
    assert_ne!(clean.lock_hash().unwrap(), dirty.lock_hash().unwrap());
    assert_eq!(strip_hidden(smuggled), ("Read".to_string(), 3));
    assert_eq!(
        strip_hidden("line\n\ttab é 日本"),
        ("line\n\ttab é 日本".to_string(), 0)
    );
    let (value, removed) = sanitize_value(&json!({"a": "1", "a\u{200B}": ["x\u{FEFF}"]}));
    assert_eq!(removed, 2);
    assert_eq!(value.as_object().unwrap().len(), 2);
}

#[test]
fn lock_rejects_shadowed_and_nameless_tools() {
    assert!(matches!(
        McpLock::from_tools(&[tool("a", "1"), tool("a", "2")]),
        Err(LockError::DuplicateTool(_))
    ));
    assert!(matches!(
        McpLock::from_tools(&[json!({"description": "x"})]),
        Err(LockError::InvalidTool(0))
    ));
}

#[test]
fn lockfile_round_trips_and_rejects_unknown_versions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mcp-lock.json");
    let lock = McpLock::from_tools(&[tool("a", "1")]).unwrap();
    lock.save(&path).unwrap();
    lock.save(&path).unwrap(); // overwriting must work on Windows too
    assert_eq!(McpLock::load(&path).unwrap(), lock);
    std::fs::write(&path, r#"{"lockfileVersion":9,"tools":{}}"#).unwrap();
    assert!(matches!(
        McpLock::load(&path),
        Err(LockError::UnsupportedVersion(9))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_waits_for_every_in_flight_untrusted_read() {
    let barrier = TaintBarrier::new();
    let first = barrier.begin_untrusted();
    let second = barrier.begin_untrusted();
    let waiter = barrier.clone();
    let mut write = tokio::spawn(async move { waiter.wait_until_settled().await });

    first.scanned(false);
    assert!(
        timeout(Duration::from_millis(50), &mut write)
            .await
            .is_err(),
        "write ran while an untrusted read was still unscanned"
    );
    second.scanned(true);
    assert_eq!(write.await.unwrap(), TaintState::Tainted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn barrier_never_loses_a_wakeup_or_a_taint() {
    for _ in 0..2_000 {
        let barrier = TaintBarrier::new();
        let read = barrier.begin_untrusted();
        let waiter = barrier.clone();
        let write = tokio::spawn(async move { waiter.wait_until_settled().await });
        tokio::spawn(async move { read.scanned(true) });
        let state = timeout(Duration::from_secs(5), write)
            .await
            .expect("lost wake-up")
            .unwrap();
        assert_eq!(state, TaintState::Tainted);
    }
}

#[tokio::test]
async fn abandoned_read_fails_closed_and_discarded_read_does_not() {
    let barrier = TaintBarrier::new();
    barrier.begin_untrusted().discarded();
    assert_eq!(barrier.wait_until_settled().await, TaintState::Clean);
    drop(barrier.begin_untrusted());
    assert_eq!(barrier.wait_until_settled().await, TaintState::Tainted);
    assert_eq!(barrier.in_flight(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_write_runs_before_reads_that_arrive_after_it() {
    let barrier = OrderingBarrier::new();
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let early_read = barrier.read().await;

    let (b, o) = (barrier.clone(), Arc::clone(&order));
    let write = tokio::spawn(async move {
        let _guard = b.write().await;
        o.lock().unwrap().push("write");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (b, o) = (barrier.clone(), Arc::clone(&order));
    let late_read = tokio::spawn(async move {
        let _guard = b.read().await;
        o.lock().unwrap().push("read");
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(order.lock().unwrap().is_empty());

    drop(early_read);
    write.await.unwrap();
    late_read.await.unwrap();
    assert_eq!(*order.lock().unwrap(), ["write", "read"]);
}

#[test]
fn zwj_survives_only_in_emoji_and_indic_text() {
    for legitimate in [
        "\u{1F469}\u{200D}\u{1F4BB}",          // woman technologist
        "\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}",  // rainbow flag
        "\u{1F9D1}\u{1F3FD}\u{200D}\u{1F680}", // astronaut with skin tone
        "\u{0D28}\u{0D4D}\u{200D}",            // Malayalam chillu at word end
        "\u{0915}\u{094D}\u{200D}\u{0937}",    // Devanagari half form
        "\u{0C15}\u{0C4D}\u{200D}\u{0C37}",    // Telugu
    ] {
        assert_eq!(
            strip_hidden(legitimate),
            (legitimate.to_string(), 0),
            "{legitimate:?}"
        );
    }
    for (dirty, clean) in [
        ("ig\u{200D}nore", "ignore"),
        ("\u{200D}", ""),
        ("a\u{200D}\u{1F4BB}", "a\u{1F4BB}"),
        ("\u{1F4BB}\u{200D}a", "\u{1F4BB}a"),
        // Runs of joiners can encode hidden bits, so none of a run is kept.
        ("\u{0915}\u{200D}\u{200D}\u{0937}", "\u{0915}\u{0937}"),
        ("a\u{FE0F}", "a"),
        (
            "\u{0915}\u{200B}\u{2060}\u{FEFF}\u{202E}\u{E0041}",
            "\u{0915}",
        ),
    ] {
        assert_eq!(strip_hidden(dirty).0, clean, "{dirty:?}");
    }
}

#[test]
fn zwnj_survives_only_next_to_indic_or_arabic_script() {
    for legitimate in [
        "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}\u{0645}", // Persian "I want"
        "\u{0915}\u{094D}\u{200C}\u{0937}",                                 // Devanagari
        "\u{0C15}\u{0C4D}\u{200C}",                                         // Telugu, word end
        "\u{0646}\u{200C}a",                                                // one side is enough
    ] {
        assert_eq!(
            strip_hidden(legitimate),
            (legitimate.to_string(), 0),
            "{legitimate:?}"
        );
    }
    for (dirty, clean) in [
        ("ig\u{200C}nore", "ignore"),
        ("\u{200C}", ""),
        ("\u{1F469}\u{200C}\u{1F4BB}", "\u{1F469}\u{1F4BB}"),
        ("\u{0646}\u{200C}\u{200C}\u{0647}", "\u{0646}\u{0647}"),
        ("\u{0915}\u{200C}\u{200D}\u{0937}", "\u{0915}\u{0937}"),
        // The Arabic letter mark is itself a bidi control, not Arabic text.
        ("a\u{061C}\u{200C}b", "ab"),
    ] {
        assert_eq!(strip_hidden(dirty).0, clean, "{dirty:?}");
    }
}

#[test]
fn a_pending_lock_round_trips_and_approves_no_tool() {
    use tenon_protocol::lock::{DriftMode, DriftVerdict, McpLock, ToolsStatus};

    let text = r#"{"lockfileVersion":1,"tools":{},"tools_status":"pending_live_capture",
        "servers":{"files":{"command":"npx","args":["pkg"]}}}"#;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mcp-lock.json");
    std::fs::write(&path, text).unwrap();
    let pending = McpLock::load(&path).unwrap();
    assert_eq!(pending.tools_status, Some(ToolsStatus::PendingLiveCapture));
    pending.save(&path).unwrap();
    assert_eq!(McpLock::load(&path).unwrap(), pending);

    let live = McpLock::from_tools(&[serde_json::json!({"name": "read"})]).unwrap();
    assert!(matches!(
        pending.evaluate(&live, DriftMode::Strict),
        DriftVerdict::Reset(_)
    ));
    let DriftVerdict::Quarantine(blocked) = pending.evaluate(&live, DriftMode::Quarantine) else {
        panic!("an unpinned tool was not blocked");
    };
    assert!(blocked.contains("read"));
    // A lock captured from tools carries neither new field.
    let captured = serde_json::to_string(&live).unwrap();
    assert!(!captured.contains("tools_status") && !captured.contains("servers"));
}
