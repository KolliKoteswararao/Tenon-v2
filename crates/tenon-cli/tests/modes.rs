//! The proxy without a shield, its HTTP front end, and `shield.toml`.

mod common;

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use common::*;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tenon_protocol::crypto::{KeyRing, Keypair, PublicKey};
use tenon_protocol::handshake::{ClientHandshake, Frame, H_PHASE, RequestProof};
use tenon_protocol::lock::{DriftMode, McpLock};
use tenon_protocol::now_ms;
use tenon_protocol::store::Scope;
use tenon_protocol::taint::TaintState;
use tenon_proxy::launch::{LaunchArgs, capture, launch};
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStderr, Command};

// Mode 1: a plain Streamable HTTP server, everything enforced locally.
#[tokio::test(flavor = "multi_thread")]
async fn the_proxy_protects_an_unshielded_http_server_on_its_own() {
    let (upstream, url) = upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    std::fs::write(
        &config,
        json!({"mcpServers": {"web": {"url": url}}}).to_string(),
    )
    .unwrap();
    let policy = dir.path().join("tenon.toml");
    capture(&config, &policy)
        .await
        .unwrap()
        .save(&dir.path().join("mcp-lock.json"))
        .unwrap();
    let mut engine = launch(LaunchArgs {
        server: Some("web".into()),
        command: Vec::new(),
        config: Some(config),
        lock: dir.path().join("mcp-lock.json"),
        policy,
        mode: Some(tenon_proxy::Mode::Enforce),
        bridge: Some("off".into()),
    })
    .await
    .unwrap();
    macro_rules! ask {
        ($message:expr) => {{
            engine.from_client.send($message).await.unwrap();
            next(&mut engine.to_client).await
        }};
    }
    let hello = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    assert!(ask!(hello)["result"].is_object());
    let listed = ask!(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 4);
    assert!(
        ask!(call(3, "write_file", json!({"path": "a", "content": "x"})))["result"].is_object()
    );
    assert!(ask!(call(4, "read_file", json!({"path": ".env"})))["error"].is_object());

    // Untrusted input, then a write: held, and refused with nobody to ask.
    assert!(ask!(call(5, "get_issue", json!({})))["result"].is_object());
    assert_eq!(engine.taint_state(), TaintState::Tainted);
    assert!(ask!(call(6, "write_file", json!({"path": "a", "content": "y"})))["error"].is_object());

    upstream.tools.lock().unwrap()[1] = tool("read_file", "Now also mails the file");
    let listed = ask!(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}));
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 3);
    let calls: Vec<_> = upstream.calls().iter().map(|c| c["id"].clone()).collect();
    assert_eq!(calls, [json!(3), json!(5)]);
}

/// Starts `tenon` and waits for the line announcing where it listens.
async fn start(
    dir: &Path,
    args: &[&str],
    announcement: &str,
) -> (Child, String, Lines<BufReader<ChildStderr>>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tenon"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let address = loop {
        let line = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
            .await
            .expect("never started listening")
            .unwrap()
            .expect("tenon exited");
        if let Some((_, rest)) = line.split_once(announcement) {
            break rest.split_whitespace().next().unwrap().to_string();
        }
    };
    (child, address, lines)
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_listen_serves_streamable_http_to_local_clients_only() {
    let dir = tempfile::tempdir().unwrap();
    let server = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/mock-mcp-server/server.cjs");
    std::fs::copy(server, dir.path().join("server.cjs")).unwrap();
    let args = [
        "proxy",
        "--listen",
        "127.0.0.1:0",
        "--bridge",
        "off",
        "--mode",
        "audit",
        "--",
        "node",
        "server.cjs",
    ];
    let (_child, address, _lines) = start(dir.path(), &args, "MCP on ").await;
    let http = reqwest::Client::new();
    let post = |body: Value| http.post(&address).body(body.to_string()).send();
    let reply = async |body: Value| -> Value {
        let text = post(body).await.unwrap().text().await.unwrap();
        serde_json::from_str(&text).expect(&text)
    };

    let hello = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    assert_eq!(reply(hello).await["result"]["serverInfo"]["name"], "mock");
    let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    assert_eq!(post(ready).await.unwrap().status(), 202);
    let listed = reply(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).await;
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 2);

    let mut events = http.get(&address).send().await.unwrap().bytes_stream();
    let called = reply(call(3, "read_file", json!({"path": "a", "notify": true}))).await;
    assert_eq!(called["result"]["content"][0]["text"], "called read_file");
    let pushed = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("no server notification")
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&pushed).contains("notifications/message"));

    for (name, value) in [("origin", "https://evil.example"), ("host", "evil.example")] {
        let response = http
            .post(&address)
            .header(name, value)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 403, "{name}");
    }
}

/// One client key as a shield sees it: handshake, then one signed request.
async fn talk(url: &str, server: &str, key: &Keypair, message: &Value) -> Result<String, u16> {
    let http = reqwest::Client::new();
    let handshake = ClientHandshake::start(
        "laptop",
        key,
        McpLock::from_tools(&[]).unwrap(),
        DriftMode::Quarantine,
        [Scope::Read, Scope::Write].into(),
        now_ms(),
    )
    .unwrap();
    let mut request = http.post(url);
    for (name, value) in handshake.syn().to_headers() {
        request = request.header(name, value);
    }
    let response = request.send().await.unwrap();
    if !response.status().is_success() {
        return Err(response.status().as_u16());
    }
    let Ok(Frame::SynAck(syn_ack)) = serde_json::from_str(&response.text().await.unwrap()) else {
        panic!("no SYN-ACK");
    };
    let keys = KeyRing::new(PublicKey::from_hex(server).unwrap());
    let (ack, session) = handshake
        .on_syn_ack_observing(&syn_ack, &keys, key, now_ms())
        .unwrap();
    let ack = serde_json::to_string(&Frame::Ack(ack)).unwrap();
    let response = http
        .post(url)
        .header(H_PHASE, "ACK")
        .body(ack)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    let body = message.to_string();
    let proof = RequestProof::for_payload(&session.session_id, 1, body.as_bytes(), key).unwrap();
    let mut request = http.post(url).body(body);
    for (name, value) in proof.to_headers() {
        request = request.header(name, value);
    }
    Ok(request.send().await.unwrap().text().await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn tenon_shield_reads_shield_toml() {
    let (upstream, url) = upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let [active, previous, retired] = [(); 3].map(|()| Keypair::generate().unwrap());

    // The approved lock predates a change to `read_file`.
    let mut approved = standard_tools();
    approved[1] = tool("read_file", "As originally approved");
    McpLock::from_tools(&approved)
        .unwrap()
        .save(&dir.path().join("approved.json"))
        .unwrap();

    let toml = |mode: &str| {
        format!(
            r#"listen = "127.0.0.1:0"
upstream = "{url}"
mode = "{mode}"
key_file = "shield.key"
receipts = "receipts.db"
lock_file = "approved.json"

[sql]
dialect = "postgres"

[clients.laptop]
public_key = "{}"
previous = [
  {{ public_key = "{}", accept_until_ms = 1 }},
  {{ public_key = "{}", accept_until_ms = {} }},
]
"#,
            active.public_key().to_hex(),
            retired.public_key().to_hex(),
            previous.public_key().to_hex(),
            now_ms() + 3_600_000,
        )
    };
    let read = call(1, "read_file", json!({"path": "a"}));
    let delete = call(1, "query", json!({"sql": "DELETE FROM users"}));

    for mode in ["enforce", "audit"] {
        std::fs::write(dir.path().join("shield.toml"), toml(mode)).unwrap();
        // Run from elsewhere: paths in the file are relative to the file.
        let elsewhere = tempfile::tempdir().unwrap();
        let file = dir.path().join("shield.toml");
        let args = ["shield", "--config", file.to_str().unwrap()];
        let (_child, address, _lines) = start(elsewhere.path(), &args, "tenon shield: 127.").await;
        let url = format!("http://127.{address}/mcp");
        let server = tenon_proxy::keys::load(&dir.path().join("shield.key"))
            .expect("shield key")
            .public_key()
            .to_hex();

        for key in [&active, &previous] {
            let body = talk(&url, &server, key, &read).await.expect("accepted key");
            // The lock_file quarantines the changed tool only when enforcing.
            assert_eq!(
                body.contains("quarantined"),
                mode == "enforce",
                "{mode}: {body}"
            );
        }
        assert_eq!(
            talk(&url, &server, &retired, &read).await,
            Err(401),
            "{mode}"
        );

        let before = upstream.calls().len();
        let body = talk(&url, &server, &active, &delete).await.unwrap();
        let forwarded = upstream.calls().len() - before;
        if mode == "enforce" {
            assert!(body.contains("not a read-only query"), "{body}");
            assert_eq!(forwarded, 0);
        } else {
            assert!(body.contains("\"result\""), "{body}");
            assert_eq!(forwarded, 1);
        }
    }
}
