//! The first run of a project: an agent starts every configured server at once,
//! and none of them finds a `.tenon` folder yet. Also what a proxy that cannot
//! record says about it.

mod common;

use std::path::Path;
use std::process::Stdio;
use std::sync::Barrier;
use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use tenon_protocol::receipt::ReceiptLog;
use tenon_proxy::keys;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const WAIT: Duration = Duration::from_secs(30);

#[test]
fn ledgers_opened_together_on_a_new_project_all_open_with_one_key() {
    for round in 0..40 {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join(".tenon");
        let start = Barrier::new(8);
        let open = || -> Result<String, String> {
            start.wait();
            let key = keys::load_or_create(&state.join("receipts.key"))?;
            let public = key.public_key().to_hex();
            ReceiptLog::open(&state.join("receipts.db"), key).map_err(|e| e.to_string())?;
            Ok(public)
        };
        let opened: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8).map(|_| scope.spawn(open)).collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(
            opened[0].is_ok() && opened.iter().all(|o| *o == opened[0]),
            "round {round}: {opened:?}"
        );
    }
}

/// A project whose servers are the mock one.
fn project(servers: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let mock = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/mock-mcp-server/server.cjs");
    std::fs::copy(mock, dir.path().join("server.cjs")).unwrap();
    let configured: serde_json::Map<String, Value> = servers
        .iter()
        .map(|name| {
            let server = json!({"command": "node", "args": ["server.cjs"]});
            ((*name).to_string(), server)
        })
        .collect();
    let config = json!({"mcpServers": configured});
    std::fs::write(dir.path().join(".mcp.json"), config.to_string()).unwrap();
    dir
}

/// `tenon proxy` over stdio, as a client runs it.
struct Proxy {
    child: Child,
    stdin: ChildStdin,
    lines: Lines<BufReader<ChildStdout>>,
}

impl Proxy {
    fn start(dir: &Path, server: &str, mode: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tenon"))
            .args(["proxy", "--server", server, "--config", ".mcp.json"])
            .args(["--mode", mode, "--bridge", "off"])
            .current_dir(dir)
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self {
            child,
            stdin,
            lines,
        }
    }

    async fn ask(&mut self, message: Value) -> Value {
        self.stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .unwrap();
        self.stdin.flush().await.unwrap();
        loop {
            let line = tokio::time::timeout(WAIT, self.lines.next_line())
                .await
                .expect("no reply")
                .unwrap()
                .expect("proxy closed");
            let reply: Value = serde_json::from_str(&line).unwrap();
            if reply.get("id") == message.get("id") {
                return reply;
            }
        }
    }

    /// Ends the proxy and returns what it wrote to stderr. What it records is on
    /// disk before the answer goes out, so there is nothing to wait for.
    async fn finish(mut self) -> String {
        self.child.kill().await.unwrap();
        let mut stderr = String::new();
        let mut pipe = self.child.stderr.take().unwrap();
        tokio::time::timeout(WAIT, pipe.read_to_string(&mut stderr))
            .await
            .expect("stderr was never closed")
            .unwrap();
        stderr
    }
}

fn hello() -> Value {
    json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
}

fn write(id: u64) -> Value {
    call(id, "write_file", json!({"path": "a", "content": "x"}))
}

fn read(id: u64) -> Value {
    call(id, "read_file", json!({"path": "a"}))
}

fn texts(reply: &Value) -> Vec<&str> {
    reply["result"]["content"]
        .as_array()
        .unwrap_or_else(|| panic!("no content: {reply}"))
        .iter()
        .filter_map(|c| c["text"].as_str())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_servers_started_together_on_a_new_project_both_record() {
    for round in 0..30 {
        let dir = project(&["files", "notes"]);
        let mut files = Proxy::start(dir.path(), "files", "audit");
        let mut notes = Proxy::start(dir.path(), "notes", "audit");
        let (one, two) = tokio::join!(files.ask(write(1)), notes.ask(write(1)));
        // Recording works, so nothing is added to what the server said.
        let started = files.ask(hello()).await;
        assert!(started["result"]["instructions"].is_null(), "{started}");
        assert_eq!(texts(&one), ["called write_file"], "round {round}");
        assert_eq!(texts(&two), ["called write_file"], "round {round}");
        for stderr in [files.finish().await, notes.finish().await] {
            assert!(!stderr.contains(" is off"), "round {round}: {stderr}");
        }

        let history = Command::new(env!("CARGO_BIN_EXE_tenon"))
            .args(["history", "--json"])
            .current_dir(dir.path())
            .output()
            .await
            .unwrap();
        let entries: Vec<Value> = serde_json::from_slice(&history.stdout).unwrap();
        assert_eq!(entries.len(), 2, "round {round}: {entries:?}");
    }
}

/// A key file that cannot be used, so the proxy cannot sign what it records.
fn break_recording(dir: &Path) {
    std::fs::create_dir_all(dir.join(".tenon")).unwrap();
    std::fs::write(dir.join(".tenon/receipts.key"), "not a key\n").unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_cannot_record_says_so_in_the_answers() {
    let dir = project(&["files"]);
    let server = dir.path().join("server.cjs");
    let own = std::fs::read_to_string(&server)
        .unwrap()
        .replace("serverInfo:", "instructions: 'Be careful.', serverInfo:");
    std::fs::write(&server, own).unwrap();
    break_recording(dir.path());
    let mut proxy = Proxy::start(dir.path(), "files", "audit");
    // Some clients show the model a structured result in place of the text
    // blocks, so the warning is also in the instructions read at the start.
    let started = proxy.ask(hello()).await;
    let instructions = started["result"]["instructions"]
        .as_str()
        .unwrap_or_default();
    assert!(instructions.contains("recording is off"), "{started}");
    assert!(instructions.ends_with("Be careful."), "{started}");
    let warned = |reply: &Value| {
        let texts = texts(reply);
        // What the server said is still there, first and unchanged.
        assert!(texts[0].starts_with("called "), "{reply}");
        texts[1..].iter().any(|t| t.contains("recording is off"))
    };
    // Said at once, even by a call that changes nothing.
    assert!(warned(&proxy.ask(read(1)).await));
    // Not repeated on every read, but on every call that may change something.
    assert!(!warned(&proxy.ask(read(2)).await));
    assert!(warned(&proxy.ask(write(3)).await));
    assert!(warned(&proxy.ask(write(4)).await));
    proxy.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_can_log_but_not_undo_says_so() {
    let dir = project(&["files"]);
    // A table the undo journal cannot index: logging works and undo does not.
    let state = dir.path().join(".tenon");
    let key = keys::load_or_create(&state.join("receipts.key")).unwrap();
    let log = ReceiptLog::open(&state.join("receipts.db"), key).unwrap();
    log.sender()
        .run(|db, _| db.execute_batch("CREATE TABLE undo_frames (other)"))
        .await
        .unwrap()
        .unwrap();
    drop(log);

    let mut proxy = Proxy::start(dir.path(), "files", "audit");
    let reply = proxy.ask(write(1)).await;
    assert!(
        texts(&reply).iter().any(|t| t.contains("undo is off")),
        "{reply}"
    );
    proxy.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn enforce_mode_names_the_cause_when_it_refuses_for_want_of_recording() {
    let dir = project(&["files"]);
    let locked = Command::new(env!("CARGO_BIN_EXE_tenon"))
        .arg("lock")
        .current_dir(dir.path())
        .output()
        .await
        .unwrap();
    assert!(locked.status.success(), "{locked:?}");
    break_recording(dir.path());
    let mut proxy = Proxy::start(dir.path(), "files", "enforce");
    let refused = proxy.ask(write(1)).await;
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("recording is off"), "{refused}");
    proxy.finish().await;
}
