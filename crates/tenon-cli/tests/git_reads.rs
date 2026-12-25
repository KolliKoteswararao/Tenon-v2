//! Enforce mode lets an agent look at a git repository without asking, and
//! still keeps changes and secrets back.

mod common;

use std::collections::BTreeSet;

use common::*;
use serde_json::{Value, json};
use tenon_protocol::store::Scope;
use tenon_protocol::taint::TaintState;
use tenon_proxy::Mode;
use tenon_proxy::paths::Sandbox;
use tenon_proxy::policy::{Verdict, judge_call};

#[tokio::test(flavor = "multi_thread")]
async fn enforce_mode_lets_git_be_read_and_holds_what_changes_it() {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("tenon.toml"), "").unwrap();
    let mut h = harness_in(project.path(), "127.0.0.1:0", "git", Mode::Enforce).await;
    let tools = [
        tool("git_status", "Shows the working tree status"),
        tool("git_show", "Shows the contents of a commit"),
        tool("git_commit", "Records changes to the repository"),
    ];
    h.list(1, &tools).await;
    let repo = project.path().to_str().unwrap();

    h.send(call(2, "git_status", json!({"repo_path": repo})))
        .await;
    let asked = next(&mut h.server_rx).await;
    assert_eq!(asked["params"]["name"], "git_status");
    h.server_tx
        .send(text_result(&asked["id"], "clean"))
        .await
        .unwrap();
    assert_eq!(
        next(&mut h.engine.to_client).await,
        text_result(&json!(2), "clean")
    );

    let secret = json!({"repo_path": repo, "revision": "HEAD:.env"});
    h.send(call(3, "git_show", secret)).await;
    let refused = next(&mut h.engine.to_client).await;
    let message = refused["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("protected"), "{refused}");

    // Held for a person, with nobody there to say yes.
    let commit = json!({"repo_path": repo, "message": "x"});
    h.send(call(4, "git_commit", commit)).await;
    silent(&mut h.server_rx).await;
}

#[test]
fn a_secret_file_is_not_read_out_of_git_history() {
    let dir = tempfile::tempdir().unwrap();
    let sandbox = Sandbox::new(dir.path(), &[]).unwrap();
    let judged = |tool: &str, arguments: Value| {
        judge_call(
            tool,
            &arguments,
            Scope::Read,
            TaintState::Clean,
            &sandbox,
            &BTreeSet::new(),
        )
    };
    for revision in ["HEAD:.env", ":.env", ":0:.env", "HEAD~2:.ssh/id_rsa"] {
        let verdict = judged("git_show", json!({"repo_path": ".", "revision": revision}));
        assert!(matches!(verdict, Verdict::Block(_)), "{revision}");
    }
    let range = json!({"repo_path": ".", "target": "HEAD~1:.env..HEAD:.env"});
    assert!(matches!(judged("git_diff", range), Verdict::Block(_)));
    for revision in ["HEAD", "HEAD~1", "HEAD:README.md", "main:src/app.rs"] {
        let arguments = json!({"repo_path": ".", "revision": revision});
        assert_eq!(judged("git_show", arguments), Verdict::Allow, "{revision}");
    }
}
