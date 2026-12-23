//! Regression tests for the 2026-12-23 audit findings in the proxy.

mod common;

use common::*;
use serde_json::{Value, json};
use tenon_protocol::lock::DriftMode;

// H1: a message without an id skipped every check.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_without_an_id_is_forwarded_only_if_it_is_a_notification() {
    let mut h = harness(DriftMode::Quarantine, None).await;
    h.list(1, &standard_tools()).await;
    let params = json!({"name": "write_file", "arguments": {"path": ".env", "content": "x"}});
    let mut events = h.bridge.subscribe();
    for message in [
        json!({"jsonrpc": "2.0", "method": "tools/call", "params": params}),
        json!({"jsonrpc": "2.0", "id": null, "method": "tools/call", "params": params}),
        json!({"jsonrpc": "2.0", "method": "resources/read", "params": {"uri": "a"}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": ["tools/call"], "params": params}),
        json!({"jsonrpc": "2.0", "params": params}),
    ] {
        h.send(message).await;
        // Each drop is recorded.
        let text = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
            .await
            .expect("the drop was not recorded")
            .unwrap();
        let event: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(event["decision"], "BLOCK", "{event}");
    }
    silent(&mut h.server_rx).await;

    h.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    assert_eq!(
        next(&mut h.server_rx).await["method"],
        "notifications/initialized"
    );
}

// H4: a slow path must not stall the messages behind it.
#[tokio::test(flavor = "multi_thread")]
async fn a_network_path_is_refused_at_once_and_other_traffic_continues() {
    let mut h = harness(DriftMode::Quarantine, None).await;
    h.list(1, &standard_tools()).await;
    let started = std::time::Instant::now();
    h.send(call(
        2,
        "read_file",
        json!({"path": r"\\10.255.255.1\share\x"}),
    ))
    .await;
    h.send(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
        .await;
    assert_eq!(next(&mut h.server_rx).await["method"], "ping");
    let refused = next(&mut h.engine.to_client).await;
    assert_eq!(refused["id"], 2);
    assert!(refused["error"].is_object(), "{refused}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
