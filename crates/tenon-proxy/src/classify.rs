//! What a tool can do, decided from its name, description and local policy.
//! Server annotations such as `readOnlyHint` are claims by the party being
//! policed, so they are never used.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use tenon_protocol::store::Scope;
use tenon_scanner::tools::{Class, classify};

use crate::rpc::strings;

const READ_VERBS: &[&str] = &[
    "get", "list", "read", "search", "find", "describe", "show", "query", "fetch", "count", "stat",
    "view", "check", "lookup", "browse", "select",
];
/// Read-only tools of the official git and filesystem servers whose names do not
/// start with a read verb, with every argument each one takes.
const KNOWN_READS: &[(&str, &[&str])] = &[
    ("git_status", &["repo_path"]),
    ("git_diff_unstaged", &["repo_path", "context_lines"]),
    ("git_diff_staged", &["repo_path", "context_lines"]),
    ("git_diff", &["repo_path", "target", "context_lines"]),
    ("git_diff_summary", &["repo_path", "scope", "target"]),
    (
        "git_log",
        &["repo_path", "max_count", "start_timestamp", "end_timestamp"],
    ),
    ("git_show", &["repo_path", "revision"]),
    (
        "git_branch",
        &["repo_path", "branch_type", "contains", "not_contains"],
    ),
    ("git_remote", &["repo_path"]),
    ("directory_tree", &["path", "excludePatterns"]),
];
const SHELL_WORDS: &[&str] = &[
    "shell",
    "exec",
    "execute",
    "bash",
    "terminal",
    "command",
    "cmd",
    "powershell",
    "spawn",
    "eval",
    "run",
];
const WRITE_WORDS: &[&str] = &[
    "write", "create", "update", "delete", "remove", "edit", "move", "rename", "append", "insert",
    "drop", "set", "put", "patch", "save", "commit", "merge", "install", "kill",
];
const NETWORK_WORDS: &[&str] = &[
    "send", "post", "publish", "upload", "push", "email", "webhook", "notify", "share", "request",
    "http",
];

/// Splits `write_file`, `writeFile` and `fs.write-file` into words.
pub(crate) fn words(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut boundary = true;
    let mut lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            boundary = true;
            continue;
        }
        if boundary || (c.is_uppercase() && lower) {
            words.push(String::new());
        }
        boundary = false;
        lower = c.is_lowercase() || c.is_numeric();
        if let Some(word) = words.last_mut() {
            word.extend(c.to_lowercase());
        }
    }
    words
}

/// A known read, asked for nothing more than it is known to take. git takes a
/// value that starts with `-` as an option, and `--output=` writes a file.
fn known_read(name: &str, arguments: &Value) -> bool {
    let asks_only = |takes: &[&str]| match arguments {
        Value::Null => true,
        Value::Object(given) => given.keys().all(|key| takes.contains(&key.as_str())),
        _ => false,
    };
    let mut values = Vec::new();
    strings(arguments, "", &mut values);
    KNOWN_READS
        .iter()
        .any(|(tool, takes)| *tool == name && asks_only(takes))
        && !values.iter().any(|(_, value)| value.starts_with('-'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolProfile {
    pub scope: Scope,
    /// Its output is written by people outside the session.
    pub untrusted: bool,
}

/// `overrides` comes from `tenon.toml`, which the user controls and so wins.
pub fn profile(
    name: &str,
    description: &str,
    arguments: &Value,
    overrides: &BTreeMap<String, BTreeSet<Class>>,
) -> ToolProfile {
    let configured = overrides.get(name);
    let classes: BTreeSet<Class> = match configured {
        Some(classes) => classes.clone(),
        None => classify(name, description).into_iter().collect(),
    };
    let words = words(name);
    let has = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
    let reads = words
        .first()
        .is_some_and(|w| READ_VERBS.contains(&w.as_str()))
        || known_read(name, arguments);
    let guess = configured.is_none();
    let scope = if classes.contains(&Class::Shell) || (guess && !reads && has(SHELL_WORDS)) {
        Scope::Shell
    } else if classes.contains(&Class::WriteRemote) || (guess && !reads && has(NETWORK_WORDS)) {
        Scope::Network
    } else if classes.contains(&Class::WriteLocal) || (guess && !reads && has(WRITE_WORDS)) {
        Scope::Write
    } else if guess && !reads {
        // An unrecognised verb is assumed to change something.
        Scope::Write
    } else {
        Scope::Read
    };
    ToolProfile {
        scope,
        untrusted: classes.contains(&Class::UntrustedInput),
    }
}
