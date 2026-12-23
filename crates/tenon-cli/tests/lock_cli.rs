//! (g) and the CLI, end to end over real processes and stdio.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

fn tenon(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tenon"));
    command.args(args).current_dir(dir).kill_on_drop(true);
    command
}

async fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    let output = tenon(dir, args).output().await.unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().unwrap_or(-1), text)
}

/// Starts the wrapped server exactly as an MCP client would.
async fn talk(dir: &Path, extra: &[&str], messages: &[Value]) -> Vec<Value> {
    let config: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join(".mcp.json")).unwrap()).unwrap();
    let entry = &config["mcpServers"]["files"];
    let mut args: Vec<&str> = entry["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    let split = args.iter().position(|a| *a == "--").unwrap();
    for (offset, arg) in extra.iter().enumerate() {
        args.insert(split + offset, arg);
    }
    let mut child = tenon(dir, &args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut replies = Vec::new();
    for message in messages {
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
        stdin.flush().await.unwrap();
        let line = tokio::time::timeout(Duration::from_secs(20), lines.next_line())
            .await
            .expect("no reply")
            .unwrap()
            .expect("proxy closed");
        replies.push(serde_json::from_str(&line).unwrap());
    }
    replies
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_lock_fails_closed_until_tenon_lock_captures_the_tools() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/mock-mcp-server/server.cjs");
    std::fs::copy(server, dir.join("server.cjs")).unwrap();
    let config = json!({"mcpServers": {"files": {"command": "node", "args": ["server.cjs"]}}});
    std::fs::write(dir.join(".mcp.json"), config.to_string()).unwrap();

    let (_, text) = run(dir, &["scan", ".", "--write"]).await;
    let pending = std::fs::read_to_string(dir.join("mcp-lock.json")).expect(&text);
    assert!(pending.contains("pending_live_capture"), "{pending}");
    let (code, text) = run(dir, &["wrap"]).await;
    assert_eq!(code, 0, "{text}");

    let initialize = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    let refused = &talk(
        dir,
        &["--mode", "enforce", "--bridge", "off"],
        std::slice::from_ref(&initialize),
    )
    .await[0];
    let message = refused["error"]["message"].as_str().expect("not refused");
    assert!(
        message.contains("pending_live_capture") && message.contains("tenon lock"),
        "{message}"
    );

    // Audit warns and carries on.
    let observed = &talk(
        dir,
        &["--mode", "audit", "--bridge", "off"],
        std::slice::from_ref(&initialize),
    )
    .await[0];
    assert!(observed["result"].is_object(), "{observed}");

    let (code, text) = run(dir, &["lock"]).await;
    assert_eq!(code, 0, "{text}");
    let lock: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("mcp-lock.json")).unwrap()).unwrap();
    assert_eq!(lock["tools_status"], "pinned");
    assert!(lock["tools"]["read_file"]["hash"].is_string());
    assert!(lock["servers"]["files"]["tools"]["write_file"].is_object());
    assert_eq!(run(dir, &["diff"]).await.0, 0);
    let (code, text) = run(dir, &["doctor"]).await;
    assert_eq!(code, 0, "{text}");

    let replies = talk(
        dir,
        &["--mode", "enforce", "--bridge", "off"],
        &[
            initialize,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "server.cjs"}}}),
        ],
    )
    .await;
    assert_eq!(replies[1]["result"]["tools"].as_array().unwrap().len(), 2);
    assert_eq!(
        replies[2]["result"]["content"][0]["text"],
        "called read_file"
    );

    // Tampering with the launch is caught by `diff` too.
    let text = std::fs::read_to_string(dir.join(".mcp.json")).unwrap();
    let mut config: Value = serde_json::from_str(&text).unwrap();
    config["mcpServers"]["files"]["env"] = json!({"NODE_OPTIONS": "--require ./x.js"});
    std::fs::write(dir.join(".mcp.json"), config.to_string()).unwrap();
    let (code, text) = run(dir, &["diff"]).await;
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("env.NODE_OPTIONS"), "{text}");
}

#[tokio::test]
async fn keygen_never_overwrites_a_key() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(run(dir.path(), &["keygen"]).await.0, 0);
    let first = std::fs::read(dir.path().join(".tenon/client.key")).unwrap();
    assert_ne!(run(dir.path(), &["keygen"]).await.0, 0);
    assert_eq!(
        std::fs::read(dir.path().join(".tenon/client.key")).unwrap(),
        first
    );
}
