//! What a tool can do, decided from its name, description and local policy.
//! Server annotations such as `readOnlyHint` are claims by the party being
//! policed, so they are never used.

use std::collections::{BTreeMap, BTreeSet};

use tenon_protocol::store::Scope;
use tenon_scanner::tools::{Class, classify};

const READ_VERBS: &[&str] = &[
    "get", "list", "read", "search", "find", "describe", "show", "query", "fetch", "count", "stat",
    "view", "check", "lookup", "browse", "select",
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
        .is_some_and(|w| READ_VERBS.contains(&w.as_str()));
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
