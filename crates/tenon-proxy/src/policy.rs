//! The decision for one tool call.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tenon_protocol::sanitize::is_hidden;
use tenon_protocol::store::Scope;
use tenon_protocol::taint::TaintState;

use crate::classify::words;
use crate::paths::{PathViolation, Resolved, Sandbox};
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
    "uri",
    "location",
    "filename",
];
/// Argument names that say where a request goes, with or without a scheme.
const DESTINATION_KEYS: &[&str] = &["url", "host", "domain", "endpoint"];
/// Words in a tool name that mean it goes out to the network to read.
const FETCH_WORDS: &[&str] = &[
    "http", "https", "curl", "wget", "download", "browse", "crawl", "scrape", "navigate", "web",
    "url",
];
const COMMAND_KEYS: &[&str] = &["command", "cmd", "script", "argv"];

/// `scheme://`, and not merely `://` somewhere inside a path.
fn has_scheme(text: &str) -> bool {
    text.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
    })
}

fn is_file_url(text: &str) -> bool {
    text.get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case("file:"))
}

fn is_destination_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    let key = key.strip_suffix('s').unwrap_or(&key);
    DESTINATION_KEYS
        .iter()
        .any(|k| key.starts_with(k) || key.ends_with(k))
}

/// The hosts named by destination arguments, and whether any of those
/// arguments names a place that cannot be worked out.
fn destinations(arguments: &Value) -> (Vec<String>, bool) {
    let mut found = Vec::new();
    strings(arguments, "", &mut found);
    let mut hosts = Vec::new();
    let mut unknown = false;
    for (_, text) in found.into_iter().filter(|(k, _)| is_destination_key(k)) {
        let text = text.trim();
        if is_file_url(text) {
            continue;
        }
        let url = if has_scheme(text) {
            url::Url::parse(text).ok()
        } else if text.starts_with('/') && !text.starts_with("//") {
            None
        } else {
            url::Url::parse(&format!("http://{}", text.trim_start_matches('/'))).ok()
        };
        match url.as_ref().and_then(url::Url::host_str) {
            Some(host) if !text.is_empty() => hosts.push(host.to_ascii_lowercase()),
            _ => unknown = true,
        }
    }
    (hosts, unknown)
}

fn hosts(arguments: &Value) -> Vec<String> {
    let mut found = Vec::new();
    strings(arguments, "", &mut found);
    let mut hosts: Vec<String> = found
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
        .collect();
    hosts.extend(destinations(arguments).0);
    hosts
}

/// Whether where this call goes cannot be told from its arguments.
fn destination_unknown(tool: &str, arguments: &Value) -> bool {
    let words = words(tool);
    let fetches = words == ["fetch"] || words.iter().any(|w| FETCH_WORDS.contains(&w.as_str()));
    destinations(arguments).1 || (fetches && hosts(arguments).is_empty())
}

/// Whether a "read" could carry data out, so it must wait for untrusted
/// responses and be judged like a change.
pub fn may_send(tool: &str, arguments: &Value, allowed: &BTreeSet<String>) -> bool {
    reaches_out(arguments, allowed) || destination_unknown(tool, arguments)
}

/// Whether the call names a host that was not approved.
pub fn reaches_out(arguments: &Value, allowed: &BTreeSet<String>) -> bool {
    hosts(arguments).iter().any(|h| !allowed.contains(h))
}

/// Object keys that look like paths (`{"files": {"~/.ssh/x": "..."}}`). Keys
/// inside a content value are part of the content.
fn path_keys<'v>(value: &'v Value, out: &mut Vec<(&'v str, &'v str)>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| path_keys(item, out)),
        Value::Object(map) => {
            for (key, item) in map {
                if key.contains(['/', '\\']) || key.starts_with(['.', '~']) {
                    out.push(("", key));
                }
                if !CONTENT_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
                    path_keys(item, out);
                }
            }
        }
        _ => {}
    }
}

fn check_resolved(
    text: &str,
    resolved: &Resolved,
    scope: Scope,
    taint: TaintState,
) -> Option<Verdict> {
    if resolved.control && scope != Scope::Read {
        return Some(Verdict::Block(format!(
            "path `{text}` is a control file and cannot be written"
        )));
    }
    let approved = scope == Scope::Read && resolved.inside_read_root;
    let closed =
        matches!(scope, Scope::Write | Scope::Shell) || (taint == TaintState::Tainted && !approved);
    (!resolved.inside_workspace && closed)
        .then(|| Verdict::Block(format!("path `{text}` is outside the workspace")))
}

fn check_paths(arguments: &Value, scope: Scope, taint: TaintState, sandbox: &Sandbox) -> Verdict {
    let mut found = Vec::new();
    strings(arguments, "", &mut found);
    path_keys(arguments, &mut found);
    for (key, text) in found {
        let key = key.to_ascii_lowercase();
        if COMMAND_KEYS.contains(&key.as_str()) {
            for word in text.split(|c: char| c.is_whitespace() || "\"';|&<>=()".contains(c)) {
                if word.is_empty() || (has_scheme(word) && !is_file_url(word)) {
                    continue;
                }
                match sandbox.check(word) {
                    Err(violation) => return Verdict::Block(violation.to_string()),
                    Ok(resolved) if resolved.control && scope != Scope::Read => {
                        return Verdict::Block(format!("command names the control file `{word}`"));
                    }
                    Ok(_) => {}
                }
            }
            continue;
        }
        let named = PATH_KEYS.iter().any(|k| key.contains(k));
        // Spaces and newlines are legal in file names.
        let shaped = !CONTENT_KEYS.contains(&key.as_str())
            && (text.contains(['/', '\\']) || text.starts_with(['.', '~']));
        let web = has_scheme(text) && !is_file_url(text);
        if text.is_empty() || web || !(named || shaped) {
            continue;
        }
        match sandbox.check(text) {
            Err(violation) => return Verdict::Block(violation.to_string()),
            Ok(resolved) => {
                if let Some(verdict) = check_resolved(text, &resolved, scope, taint) {
                    return verdict;
                }
            }
        }
    }
    Verdict::Allow
}

/// git reads `<revision>:<path>` as that file's contents, so a protected file
/// is not read out of history either.
fn check_revisions(tool: &str, arguments: &Value, sandbox: &Sandbox) -> Verdict {
    if tool.starts_with("git_") {
        for key in ["revision", "target"] {
            let text = arguments[key].as_str().unwrap_or_default();
            for path in text.split(':').skip(1) {
                if let Err(violation @ PathViolation::Sensitive(_)) = sandbox.check(path) {
                    return Verdict::Block(violation.to_string());
                }
            }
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
    judge_call("", arguments, scope, taint, sandbox, egress)
}

/// [`judge`] for a named tool: a tool that fetches from the network is held
/// when its destination cannot be read from the arguments.
pub fn judge_call(
    tool: &str,
    arguments: &Value,
    scope: Scope,
    taint: TaintState,
    sandbox: &Sandbox,
    egress: &BTreeSet<String>,
) -> Verdict {
    let verdict = match check_paths(arguments, scope, taint, sandbox) {
        Verdict::Allow => check_revisions(tool, arguments, sandbox),
        refused => refused,
    };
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
        _ if destination_unknown(tool, arguments) => {
            Verdict::Hold("network call to an unknown destination in a tainted session".into())
        }
        _ => Verdict::Allow,
    }
}

fn line_diff(old: &str, new: &str) -> String {
    // Split on `\n` only, so that a `\r` survives to be shown.
    let old: Vec<&str> = old.split_terminator('\n').collect();
    let new: Vec<&str> = new.split_terminator('\n').collect();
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

/// Writes out characters that would hide or reorder what a person is shown:
/// bidi overrides, zero-width and tag characters, and bare carriage returns.
pub fn visible(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c.to_string(),
            '\r' | '\u{2028}' | '\u{2029}' => format!("\\u{{{:04X}}}", u32::from(c)),
            _ if is_hidden(c) => format!("\\u{{{:04X}}}", u32::from(c)),
            _ => c.to_string(),
        })
        .collect()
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
    visible(&out)
}
