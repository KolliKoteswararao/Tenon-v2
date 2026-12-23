mod common;

use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use tenon_protocol::crypto::Keypair;
use tenon_protocol::lock::DriftMode;
use tenon_proxy::bridge::{Action, Bridge, HoldOutcome};
use tenon_proxy::config::{load_servers, wrap};
use tenon_proxy::launch::{LaunchArgs, capture, launch};
use tenon_shield::{Shield, ShieldConfig};

/// The shield must hand the proxy the very definitions it hashed.
#[tokio::test(flavor = "multi_thread")]
async fn a_shielded_tool_with_unusual_text_is_not_mistaken_for_drift() {
    let (upstream, upstream_url) = upstream().await;
    *upstream.tools.lock().unwrap() = vec![tool(
        "read_file",
        "Read\u{200B} a file. Example: password=Hunter2Hunter2Hunter2",
    )];
    let dir = tempfile::tempdir().unwrap();
    let client = Keypair::generate().unwrap();
    let server = Keypair::generate().unwrap();
    let server_hex = server.public_key().to_hex();
    let config: ShieldConfig = toml::from_str(&format!(
        "upstream = \"{upstream_url}\"\nreceipts = {:?}\n[clients.laptop]\npublic_key = \"{}\"\n",
        dir.path().join("receipts.db"),
        client.public_key().to_hex()
    ))
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(Shield::new(config, server).unwrap().serve(listener));

    std::fs::write(dir.path().join("client.key"), client.secret_hex()).unwrap();
    let policy = dir.path().join("tenon.toml");
    std::fs::write(&policy, format!("[servers.db.shield]\npublic_key = \"{server_hex}\"\nclient_id = \"laptop\"\nkey_file = \"client.key\"\n")).unwrap();
    let client_config = dir.path().join("config.json");
    std::fs::write(
        &client_config,
        json!({"mcpServers": {"db": {"url": url}}}).to_string(),
    )
    .unwrap();
    capture(&client_config, &policy)
        .await
        .unwrap()
        .save(&dir.path().join("mcp-lock.json"))
        .unwrap();
    let mut engine = launch(LaunchArgs {
        server: Some("db".into()),
        command: Vec::new(),
        config: Some(client_config),
        lock: dir.path().join("mcp-lock.json"),
        policy,
        mode: Some(tenon_proxy::Mode::Enforce),
        bridge: Some("off".into()),
    })
    .await
    .unwrap();
    engine
        .from_client
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await
        .unwrap();
    let listed = next(&mut engine.to_client).await;
    let tools = listed["result"]["tools"].as_array().expect("listed");
    assert_eq!(tools.len(), 1, "falsely quarantined: {listed}");
    // The model still never sees the invisible character.
    assert!(
        !tools[0]["description"]
            .as_str()
            .unwrap()
            .contains('\u{200B}')
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_cancelled_while_held_never_runs() {
    let mut h = harness(DriftMode::Quarantine, None).await;
    h.list(1, &standard_tools()).await;
    let mut events = h.bridge.subscribe();
    h.send(call(2, "get_issue", json!({}))).await;
    let read = next(&mut h.server_rx).await;
    h.server_tx
        .send(text_result(&read["id"], "body"))
        .await
        .unwrap();
    next(&mut h.engine.to_client).await;
    h.send(call(3, "write_file", json!({"path": "a", "content": "x"})))
        .await;
    let request_id = loop {
        let event: Value = serde_json::from_str(&events.recv().await.unwrap()).unwrap();
        if event["type"] == "hold" {
            break event["request_id"].as_str().unwrap().to_string();
        }
    };
    h.send(
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": {"requestId": 3}}),
    )
    .await;
    assert_eq!(
        next(&mut h.server_rx).await["method"],
        "notifications/cancelled"
    );
    h.bridge.decide(&request_id, Action::ApproveOnce);
    silent(&mut h.server_rx).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_proxy_relays_its_holds_through_the_first() {
    let state = tempfile::tempdir().unwrap();
    let token = state.path().join("bridge.token");
    let first = Bridge::start("127.0.0.1:0".parse().unwrap(), Vec::new(), &token)
        .await
        .unwrap();
    let second = Bridge::start(first.address().unwrap(), Vec::new(), &token)
        .await
        .unwrap();
    let mut events = first.subscribe();
    let waiting = tokio::spawn(async move {
        let event = json!({"type": "hold", "request_id": "abc"});
        second.hold("abc", event, Duration::from_secs(10)).await
    });
    let seen = events.recv().await.unwrap();
    assert!(seen.contains("\"abc\""));
    assert!(first.decide("abc", Action::ApproveOnce));
    assert_eq!(waiting.await.unwrap(), HoldOutcome::Approved);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hold_whose_asker_gave_up_is_withdrawn() {
    let state = tempfile::tempdir().unwrap();
    let token = state.path().join("bridge.token");
    let first = Bridge::start("127.0.0.1:0".parse().unwrap(), Vec::new(), &token)
        .await
        .unwrap();
    let second = Bridge::start(first.address().unwrap(), Vec::new(), &token)
        .await
        .unwrap();
    let mut events = first.subscribe();
    let event = json!({"type": "hold", "request_id": "gone"});
    let outcome = second.hold("gone", event, Duration::from_millis(300)).await;
    assert_eq!(outcome, HoldOutcome::TimedOut);
    let resolved = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event: Value = serde_json::from_str(&events.recv().await.unwrap()).unwrap();
            if event["type"] == "hold_resolved" {
                break event;
            }
        }
    })
    .await
    .expect("the hold was never withdrawn");
    assert_eq!(resolved["outcome"], "abandoned");
    assert!(first.pending().is_empty());
}

#[test]
fn wrapping_is_repeatable_and_keeps_the_pin() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".mcp.json");
    let original = json!({"mcpServers": {
        "a": {"command": "npx", "args": ["-y", "pkg@1.0.0"], "env": {"TOKEN": "t"}},
        "b": {"url": "https://tools.acme.io/mcp", "headers": {"Authorization": "Bearer ${T}"}},
    }});
    std::fs::write(&path, original.to_string()).unwrap();
    let before = load_servers(&path).unwrap();
    for _ in 0..2 {
        let (json, wrapped) = wrap(&path, "/opt/tenon", &["--lock".into(), "l".into()]).unwrap();
        assert_eq!(wrapped, ["a", "b"]);
        assert_eq!(json["mcpServers"]["a"]["command"], "/opt/tenon");
        assert!(json["mcpServers"]["b"].get("url").is_none());
        std::fs::write(&path, json.to_string()).unwrap();
        let after = load_servers(&path).unwrap();
        for name in ["a", "b"] {
            assert_eq!(before[name].pin, after[name].pin, "{name}");
        }
    }
}
