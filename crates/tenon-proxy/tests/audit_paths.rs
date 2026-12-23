//! Regression tests for the 2026-12-23 audit findings in the path and egress
//! rules (H2 to H5).

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tenon_protocol::store::Scope;
use tenon_protocol::taint::TaintState;
use tenon_proxy::paths::{PathViolation, Sandbox};
use tenon_proxy::policy::{Verdict, judge, judge_call, may_send};

fn sandbox() -> (tempfile::TempDir, Sandbox) {
    let dir = tempfile::tempdir().unwrap();
    let sandbox = Sandbox::new(dir.path(), &[]).unwrap();
    (dir, sandbox)
}

fn verdict(arguments: &Value, scope: Scope, taint: TaintState, sandbox: &Sandbox) -> Verdict {
    let egress = BTreeSet::from(["api.approved.example".to_string()]);
    judge(arguments, scope, taint, sandbox, &egress)
}

fn blocked(arguments: &Value, scope: Scope, sandbox: &Sandbox) -> bool {
    matches!(
        verdict(arguments, scope, TaintState::Clean, sandbox),
        Verdict::Block(_)
    )
}

// H2
#[test]
fn every_path_shaped_value_and_key_is_inspected() {
    let (_dir, sandbox) = sandbox();
    for arguments in [
        json!({"name": "~/.ssh/my key"}),
        json!({"items": ["/home/a b/.aws/credentials"]}),
        json!({"uri": "file:///home/u/.ssh/id_rsa"}),
        json!({"uri": "FILE:///home/u/.ssh/id_rsa"}),
        json!({"location": ".env"}),
        json!({"filename": ".env"}),
        json!({"files": {"~/.ssh/authorized_keys": "ssh-rsa AAAA"}}),
        json!({"name": "a/../../.ssh/id://x"}),
    ] {
        assert!(blocked(&arguments, Scope::Read, &sandbox), "{arguments}");
    }
    // Prose stays prose.
    let prose = json!({"content": "see ~/.ssh/config", "message": "../.env",
        "data": {"/users": {}}});
    assert!(!blocked(&prose, Scope::Write, &sandbox));
}

// H3
#[test]
fn control_files_can_be_read_but_never_written() {
    let (_dir, sandbox) = sandbox();
    for path in [
        "tenon.toml",
        "mcp-lock.json",
        ".mcp.json",
        "sub/.cursor/mcp.json",
        ".claude/settings.json",
        ".git/config",
        "TENON.TOML",
    ] {
        let arguments = json!({"path": path});
        assert!(!blocked(&arguments, Scope::Read, &sandbox), "{path}");
        for scope in [Scope::Write, Scope::Shell, Scope::Network] {
            assert!(blocked(&arguments, scope, &sandbox), "{path} {scope:?}");
        }
    }
    let redirect = json!({"command": "echo x > tenon.toml"});
    assert!(blocked(&redirect, Scope::Shell, &sandbox));
}

// A workspace that itself lives under `.claude/` must stay usable.
#[test]
fn a_workspace_inside_a_control_folder_can_still_be_written() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join(".claude/worktrees/feature");
    std::fs::create_dir_all(&root).unwrap();
    let sandbox = Sandbox::new(&root, &[]).unwrap();
    assert!(!blocked(
        &json!({"path": "src/a.rs"}),
        Scope::Write,
        &sandbox
    ));
    let absolute = root.join("b.rs");
    assert!(!blocked(&json!({"path": absolute}), Scope::Write, &sandbox));
    let up = dir.path().join(".claude/settings.json");
    assert!(blocked(&json!({"path": up}), Scope::Write, &sandbox));
}

// H3
#[test]
fn secret_locations_are_refused_under_any_spelling() {
    let (_dir, sandbox) = sandbox();
    for path in [
        "~/.npmrc",
        "~/.netrc",
        "~/.git-credentials",
        "~/.kube/config",
        "~/.docker/config.json",
        "~/.config/gcloud/credentials.db",
        "~/.profile",
        "~/.bash_profile",
        "~/Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
        "~/.\u{17f}sh/id_rsa",
        "~/.\u{ff33}\u{ff33}\u{ff28}/id_rsa",
        "~/.s\u{200b}sh/id_rsa",
        "~/.\u{212a}ube/config",
    ] {
        assert!(sandbox.check(path).is_err(), "{path}");
    }
}

#[test]
fn a_tainted_session_reads_outside_only_under_an_approved_root() {
    let (_dir, sandbox) = sandbox();
    let approved = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let sandbox = sandbox.with_read_roots(&[approved.path().to_path_buf()]);
    let at = |dir: &tempfile::TempDir| json!({"path": dir.path().join("notes.txt")});
    let judged = |a: &Value, scope| verdict(a, scope, TaintState::Tainted, &sandbox);
    assert_eq!(judged(&at(&approved), Scope::Read), Verdict::Allow);
    assert!(matches!(
        judged(&at(&other), Scope::Read),
        Verdict::Block(_)
    ));
    assert!(matches!(
        judged(&at(&approved), Scope::Write),
        Verdict::Block(_)
    ));
    let secret = json!({"path": approved.path().join(".npmrc")});
    assert!(matches!(judged(&secret, Scope::Read), Verdict::Block(_)));
}

// H4: resolving a UNC path sends the user's NTLM hash to the named host, and
// an unreachable one froze the gateway for 21 seconds.
#[test]
fn network_paths_are_refused_without_touching_the_network() {
    let (_dir, sandbox) = sandbox();
    let started = Instant::now();
    for path in [
        r"\\10.255.255.1\share\x",
        "//10.255.255.1/share/x",
        r"\/10.255.255.1\share",
        r"\\?\UNC\10.255.255.1\share",
        r"\\.\pipe\x",
        "file://10.255.255.1/share/x",
        "FILE://10.255.255.1/share/x",
        "file:////10.255.255.1/share/x",
        "file:%5C%5C10.255.255.1%5Cshare",
    ] {
        assert!(sandbox.check(path).is_err(), "{path}");
    }
    assert!(started.elapsed() < Duration::from_secs(2));
}

// H4 again: a URL parser folds extra slashes away, so on Linux a share written
// `file:////host/share` came out as the local folder `/host/share`.
#[test]
fn a_file_url_naming_a_host_is_refused_however_it_is_written() {
    let (_dir, sandbox) = sandbox();
    for path in [
        "file:////10.255.255.1/share/x",
        "file://///10.255.255.1/share/x",
        "file://////////10.255.255.1/share/x",
        r"file://\\10.255.255.1\share",
        r"file://\10.255.255.1\share",
        r"file:\\10.255.255.1\share",
        r"file:\\\\10.255.255.1\share",
        r"file:\//10.255.255.1/share",
        r"file:/\10.255.255.1/share",
        "file://10.255.255.1/share",
        "file:/\\/10.255.255.1/share",
        "FILE:////server/share",
        "File://Server/share",
        "file:///%2F10.255.255.1/share",
        "file:///%5C%5C10.255.255.1/share",
        "file:%2F%2F%2F%2F10.255.255.1/share",
        "file:///.//10.255.255.1/share",
        "file:///./%2e//10.255.255.1/share",
        "file:/\t///10.255.255.1/share",
        "fi\nle:////10.255.255.1/share",
        "  file:////10.255.255.1/share",
        "file://localhost//10.255.255.1/share",
        "file://localhost.evil.example/share",
    ] {
        assert!(
            matches!(sandbox.check(path), Err(PathViolation::Network(_))),
            "{path:?}: {:?}",
            sandbox.check(path)
        );
    }
}

#[test]
fn a_local_file_url_still_resolves() {
    let (dir, sandbox) = sandbox();
    let url = url::Url::from_file_path(dir.path().join("notes.txt")).unwrap();
    // `file:///tmp/...` on Unix, `file:///C:/...` on Windows.
    assert!(url.as_str().starts_with("file:///"), "{url}");
    let localhost = url.as_str().replacen("file://", "file://localhost", 1);
    for path in [url.as_str(), localhost.as_str()] {
        let resolved = sandbox.check(path).expect(path);
        assert!(resolved.inside_workspace, "{path}");
    }
}

// H5
#[test]
fn a_schemeless_destination_is_still_a_destination() {
    let (_dir, sandbox) = sandbox();
    let tainted = |arguments: &Value, tool: &str| {
        let egress = BTreeSet::from(["api.approved.example".to_string()]);
        judge_call(
            tool,
            arguments,
            Scope::Read,
            TaintState::Tainted,
            &sandbox,
            &egress,
        )
    };
    for arguments in [
        json!({"url": "evil.example/collect?d=secret"}),
        json!({"url": "//evil.example/x"}),
        json!({"host": "evil.example"}),
        json!({"domain": "evil.example"}),
        json!({"endpoint": "evil.example:8443"}),
        json!({"base_url": "api.approved.example@evil.example"}),
    ] {
        assert!(
            matches!(tainted(&arguments, "get_page"), Verdict::Block(_)),
            "{arguments}"
        );
        let egress = BTreeSet::new();
        assert!(may_send("get_page", &arguments, &egress), "{arguments}");
    }
    let approved = json!({"host": "api.approved.example"});
    assert_eq!(tainted(&approved, "get_page"), Verdict::Allow);
    for (tool, arguments) in [
        ("search_web", json!({"q": "secret"})),
        ("fetch", json!({"ref": "a"})),
        ("get_status", json!({"url": "?page=2"})),
        ("get_status", json!({"endpoint": "not a host"})),
    ] {
        assert!(
            matches!(tainted(&arguments, tool), Verdict::Hold(_)),
            "{tool} {arguments}"
        );
        assert!(may_send(tool, &arguments, &BTreeSet::new()), "{tool}");
    }
    assert_eq!(tainted(&json!({"number": 1}), "get_issue"), Verdict::Allow);
}
