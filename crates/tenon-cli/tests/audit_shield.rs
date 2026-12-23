//! Regression tests for the 2026-12-23 audit findings in the shield.

mod common;

use common::*;
use serde_json::{Value, json};

async fn ask(shield: &Deployed, session: &str, seq: u64, message: Value) -> String {
    shield.request(session, seq, &message).await.1
}

async fn add_tool(shield: &Deployed, name: &str, description: &str) {
    shield
        .upstream
        .tools
        .lock()
        .unwrap()
        .push(tool(name, description));
}

// C1: a `query` argument used to turn any tool into a "read".
#[tokio::test(flavor = "multi_thread")]
async fn a_sql_argument_never_downgrades_a_shell_or_network_tool() {
    let shield = deploy_full("", "tools = [\"run_command\", \"send_email\"]").await;
    add_tool(&shield, "run_command", "Run a shell command").await;
    add_tool(&shield, "send_email", "Send an email").await;
    let session = shield.handshake_with(&[]).await;
    // The client was granted read and write only.
    for (seq, name) in [(1, "run_command"), (2, "send_email")] {
        let body = ask(
            &shield,
            &session,
            seq,
            call(seq, name, json!({"query": "SELECT 1"})),
        )
        .await;
        assert!(body.contains("was not granted"), "{name}: {body}");
    }
    assert!(shield.upstream.calls().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_configured_sql_tools_are_downgraded_to_reads() {
    let settings = "quota = { write_per_minute = 1 }";
    let shield = deploy_full(settings, "tools = [\"update_report\"]").await;
    add_tool(&shield, "update_report", "Run a report").await;
    add_tool(&shield, "update_row", "Change a row").await;
    let session = shield.handshake_with(&[]).await;
    let select = json!({"query": "SELECT 1"});
    // Listed: a proven read, so it draws on the read quota.
    for seq in 1..=3 {
        let body = ask(
            &shield,
            &session,
            seq,
            call(seq, "update_report", select.clone()),
        )
        .await;
        assert!(body.contains("\"result\""), "{body}");
    }
    // Unlisted: still a write, and the second one exceeds the write quota.
    let first = ask(&shield, &session, 4, call(4, "update_row", select.clone())).await;
    assert!(first.contains("\"result\""), "{first}");
    let second = ask(&shield, &session, 5, call(5, "update_row", select)).await;
    assert!(second.contains("quota"), "{second}");
}

// H8: SQL under another argument name went unchecked.
#[tokio::test(flavor = "multi_thread")]
async fn every_string_argument_of_a_sql_tool_is_checked() {
    let shield = deploy_full("", "tools = [\"query\"]").await;
    let session = shield.handshake_with(&[]).await;
    for (seq, arguments) in [
        (1, json!({"sql": "SELECT 1", "then": "DELETE FROM users"})),
        (2, json!({"q": "DROP TABLE users"})),
        (3, json!({"batch": [{"text": "TRUNCATE users"}]})),
    ] {
        let body = ask(&shield, &session, seq, call(seq, "query", arguments)).await;
        assert!(body.contains("not a read-only query"), "{body}");
    }
    assert!(shield.upstream.calls().is_empty());
    let plain = json!({"sql": "SELECT 1", "database": "analytics", "format": "json"});
    let body = ask(&shield, &session, 4, call(4, "query", plain)).await;
    assert!(body.contains("\"result\""), "{body}");
}

// H1: a `tools/call` without an id skipped every check.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_without_an_id_never_reaches_the_upstream() {
    let shield = deploy().await;
    let session = shield.handshake().await;
    let params = json!({"name": "write_file", "arguments": {"path": ".env", "content": "x"}});
    for (seq, message) in [
        (
            1,
            json!({"jsonrpc": "2.0", "method": "tools/call", "params": params}),
        ),
        (
            2,
            json!({"jsonrpc": "2.0", "id": null, "method": "tools/call", "params": params}),
        ),
        (
            3,
            json!({"jsonrpc": "2.0", "method": "resources/read", "params": {"uri": "a"}}),
        ),
        (
            4,
            json!({"jsonrpc": "2.0", "id": 1, "method": ["tools/call"], "params": params}),
        ),
        (5, json!({"jsonrpc": "2.0", "params": params})),
    ] {
        let (status, body) = shield.request(&session, seq, &message).await;
        assert_eq!(status, 202, "{message}: {body}");
    }
    assert!(shield.upstream.received.lock().unwrap().iter().all(|m| {
        m["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("tenon-int-"))
            || m["method"] == "notifications/initialized"
    }));
    let note = json!({"jsonrpc": "2.0", "method": "notifications/progress"});
    shield.request(&session, 6, &note).await;
    let last = shield.upstream.received.lock().unwrap().last().cloned();
    assert_eq!(last.unwrap()["method"], "notifications/progress");
}

// M1: any key called `data` or `blob` escaped redaction.
#[tokio::test(flavor = "multi_thread")]
async fn only_real_binary_content_blocks_escape_the_scrubber() {
    let shield = deploy().await;
    let session = shield.handshake().await;
    let dirty = "hid\u{200b}den";
    *shield.upstream.result.lock().unwrap() = Some(json!({
        "content": [
            {"type": "image", "mimeType": "image/png", "data": "aGVsbG8="},
            {"type": "audio", "mimeType": "audio/wav", "data": dirty},
            {"type": "resource", "resource": {"uri": "a://b", "blob": "aGVsbG8="}},
            {"type": "text", "text": "x", "data": dirty}
        ],
        "structuredContent": {"data": dirty, "blob": dirty,
            "nested": {"type": "image", "data": dirty}}
    }));
    let body = ask(
        &shield,
        &session,
        1,
        call(1, "read_file", json!({"path": "a"})),
    )
    .await;
    assert!(!body.contains('\u{200b}'), "{body}");
    assert_eq!(body.matches("aGVsbG8=").count(), 2, "{body}");
}
