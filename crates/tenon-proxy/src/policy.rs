//! The decision for one tool call.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tenon_protocol::store::Scope;
use tenon_protocol::taint::TaintState;

use crate::paths::Sandbox;
use crate::rpc::strings;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Record and report; refuse nothing.
    Audit,
    Enforce,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Hold(String),
    Block(String),
}

/// Argument names whose values are prose or code, not locations.
const CONTENT_KEYS: &[&str] = &[
    "content",
    "text",
    "body",
    "query",
    "sql",
    "pattern",
    "message",
    "description",
    "new_string",
    "old_string",
    "data",
    "code",
    "title",
    "prompt",
];
const PATH_KEYS: &[&str] = &[
    "path",
    "file",
    "dir",
    "folder",
    "source",
    "destination",
    "target",
    "cwd",
    "root",
];
const COMMAND_KEYS: &[&str] = &["command", "cmd", "script", "argv"];

fn hosts(arguments: &Value) -> Vec<String> {
    let mut found = Vec::new();
    strings(arguments, "", &mut found);
    found
        .iter()
        .flat_map(|(_, text)| text.split(|c: char| c.is_whitespace() || "\"'<>()".contains(c)))
        .filter_map(|word| {
            let at = ["http://", "https://", "ws://", "wss://", "ftp://"]
                .iter()
                .filter_map(|scheme| word.to_ascii_lowercase().find(scheme))
                .min()?;
            let url = url::Url::parse(&word[at..]).ok()?;
            url.host_str().map(str::to_ascii_lowercase)
        })
        .collect()
}

/// Whether the call names a host that was not approved.
pub fn reaches_out(arguments: &Value, allowed: &BTreeSet<String>) -> bool {
    hosts(arguments).iter().any(|h| !allowed.contains(h))
}

fn check_paths(arguments: &Value, scope: Scope, taint: TaintState, sandbox: &Sandbox) -> Verdict {
    let mut found = Vec::new();
    strings(arguments, "", &mut found);
    for (key, text) in found {
        let key = key.to_ascii_lowercase();
        if COMMAND_KEYS.contains(&key.as_str()) {
            for word in text.split(|c: char| c.is_whitespace() || "\"';|&<>=()".contains(c)) {
                if word.is_empty() || word.contains("://") {
                    continue;
                }
                if let Err(violation) = sandbox.check(word) {
                    return Verdict::Block(violation.to_string());
                }
            }
            continue;
        }
        let named = PATH_KEYS.iter().any(|k| key.contains(k));
        let shaped = !CONTENT_KEYS.contains(&key.as_str())
            && text.len() < 4096
            && !text.contains(['\n', ' '])
            && (text.contains(['/', '\\']) || text.starts_with(['.', '~']));
        let web = text.contains("://") && !text.starts_with("file:");
        if text.is_empty() || web || !(named || shaped) {
            continue;
        }
        match sandbox.check(text) {
            Err(violation) => return Verdict::Block(violation.to_string()),
            Ok(resolved) if !resolved.inside_workspace => {
                if matches!(scope, Scope::Write | Scope::Shell) || taint == TaintState::Tainted {
                    return Verdict::Block(format!("path `{text}` is outside the workspace"));
                }
            }
            Ok(_) => {}
        }
    }
    Verdict::Allow
}

/// Protected paths are refused in any session. The rest of the restrictions
/// start once the session has read something an outsider wrote.
pub fn judge(
    arguments: &Value,
    scope: Scope,
    taint: TaintState,
    sandbox: &Sandbox,
    egress: &BTreeSet<String>,
) -> Verdict {
    let verdict = check_paths(arguments, scope, taint, sandbox);
    if verdict != Verdict::Allow || taint == TaintState::Clean {
        return verdict;
    }
    if scope == Scope::Shell {
        return Verdict::Block("shell execution in a tainted session".into());
    }
    if reaches_out(arguments, egress) {
        return Verdict::Block("unapproved network destination in a tainted session".into());
    }
    match scope {
        Scope::Write => Verdict::Hold("write in a tainted session".into()),
        Scope::Network if !hosts(arguments).is_empty() => {
            Verdict::Hold("request to an approved host in a tainted session".into())
        }
        Scope::Network => {
            Verdict::Block("data can leave through this tool and the session is tainted".into())
        }
        _ => Verdict::Allow,
    }
}

fn line_diff(old: &str, new: &str) -> String {
    let old: Vec<&str> = old.lines().collect();
    let new: Vec<&str> = new.lines().collect();
    let prefix = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let mut out = format!("@@ line {} @@\n", prefix + 1);
    for line in &old[prefix..old.len() - suffix] {
        out.push_str(&format!("-{line}\n"));
    }
    for line in &new[prefix..new.len() - suffix] {
        out.push_str(&format!("+{line}\n"));
    }
    out
}

/// Everything a person needs to approve the call, never truncated.
pub fn describe_change(tool: &str, arguments: &Value, sandbox: &Sandbox) -> String {
    let pretty = serde_json::to_string_pretty(arguments).unwrap_or_default();
    let mut out = format!("tool: {tool}\narguments:\n{pretty}\n");
    let path = ["path", "file_path", "filename"]
        .iter()
        .find_map(|k| arguments.get(k).and_then(Value::as_str));
    if let (Some(path), Some(new)) = (path, arguments.get("content").and_then(Value::as_str))
        && let Ok(resolved) = sandbox.check(path)
    {
        let old = std::fs::read_to_string(&resolved.path).unwrap_or_default();
        out.push_str(&format!(
            "\n--- a/{path}\n+++ b/{path}\n{}",
            line_diff(&old, new)
        ));
    }
    out
}
