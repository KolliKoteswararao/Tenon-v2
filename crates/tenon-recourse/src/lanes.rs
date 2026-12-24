//! How reversible a call is, decided from its name, arguments and local policy.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tenon_protocol::store::Scope;
use tenon_protocol::taint::TaintState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Lane {
    /// Reads nothing back: passed through.
    L0,
    /// A local file change that is snapshotted and can be restored.
    L1,
    /// An external write with a declared inverse call.
    L2,
    /// Irreversible or unclassified: a person decides.
    L3,
}

impl Lane {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::L0 => "L0",
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
        }
    }
}

/// What a call does to one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Write,
    Delete,
    Mkdir,
    Source,
    Destination,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub path: String,
    pub role: Role,
}

#[derive(Clone, Copy)]
enum Operation {
    One(Role),
    Move,
}

const PATH_KEYS: &[&str] = &[
    "path",
    "file_path",
    "filepath",
    "filename",
    "file",
    "target_file",
];
const SOURCE_KEYS: &[&str] = &["source", "source_path", "src", "from", "old_path"];
const DESTINATION_KEYS: &[&str] = &["destination", "destination_path", "dest", "to", "new_path"];
/// Arguments a local file tool may carry besides its paths. Anything else
/// (`owner`, `repo`, `bucket`) suggests the path is not on this machine.
const FILE_KEYS: &[&str] = &[
    "content",
    "contents",
    "text",
    "data",
    "encoding",
    "edits",
    "dryrun",
    "dry_run",
    "old_string",
    "new_string",
    "old_str",
    "new_str",
    "old_text",
    "new_text",
    "patch",
    "replace_all",
    "insert_line",
    "line",
    "overwrite",
    "recursive",
    "create_dirs",
    "mode",
    "instruction",
    "instructions",
    "code_edit",
    "explanation",
    "description",
];

/// `writeFile`, `write-file` and `write_file` as `write_file`.
pub fn normalize(tool: &str) -> String {
    let mut out = String::new();
    let mut lower = false;
    let mut boundary = false;
    for c in tool.chars() {
        if !c.is_alphanumeric() {
            boundary = true;
            continue;
        }
        if !out.is_empty() && (boundary || (c.is_uppercase() && lower)) {
            out.push('_');
        }
        boundary = false;
        lower = c.is_lowercase() || c.is_numeric();
        out.extend(c.to_lowercase());
    }
    out
}

fn known(name: &str) -> Option<Operation> {
    Some(match name {
        "write_file" | "write_text_file" | "create_file" | "edit_file" | "append_file"
        | "append_to_file" | "replace_in_file" | "str_replace" | "patch_file" => {
            Operation::One(Role::Write)
        }
        "delete_file" | "remove_file" | "unlink_file" => Operation::One(Role::Delete),
        "create_directory" | "make_directory" | "mkdir" => Operation::One(Role::Mkdir),
        "move_file" | "rename_file" => Operation::Move,
        _ => return None,
    })
}

/// For a tool the policy calls `L1` without the gateway knowing its name.
fn guessed(name: &str) -> Operation {
    let has = |word: &str| name.split('_').any(|w| w == word);
    if has("move") || has("rename") {
        Operation::Move
    } else if has("delete") || has("remove") || has("unlink") {
        Operation::One(Role::Delete)
    } else {
        Operation::One(Role::Write)
    }
}

/// The files a local filesystem tool changes. `None` unless they can all be
/// named with certainty. `declared` is set when `[lanes]` says the tool is `L1`,
/// which accepts an unfamiliar name or argument.
pub fn fs_targets(tool: &str, arguments: &Value, declared: bool) -> Option<Vec<Target>> {
    let name = normalize(tool);
    // A namespaced tool (`github.write_file`) is somebody else's write.
    let exact = tool
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '-');
    let operation = match known(&name).filter(|_| exact) {
        Some(operation) => operation,
        None if declared => guessed(&name),
        None => return None,
    };
    let arguments = arguments.as_object()?;
    let allowed: &[&[&str]] = match operation {
        Operation::One(_) => &[PATH_KEYS, FILE_KEYS],
        Operation::Move => &[SOURCE_KEYS, DESTINATION_KEYS, FILE_KEYS],
    };
    let familiar = arguments.keys().all(|key| {
        let key = key.to_ascii_lowercase();
        allowed.iter().any(|set| set.contains(&key.as_str()))
    });
    if !familiar && !declared {
        return None;
    }
    // Exactly one key of the set, holding text: two would leave a doubt.
    let only = |keys: &[&str]| {
        let mut found = arguments
            .iter()
            .filter(|(key, _)| keys.contains(&key.to_ascii_lowercase().as_str()));
        match (found.next(), found.next()) {
            (Some((_, Value::String(path))), None) if !path.is_empty() => Some(path.clone()),
            _ => None,
        }
    };
    Some(match operation {
        Operation::One(role) => vec![Target {
            path: only(PATH_KEYS)?,
            role,
        }],
        Operation::Move => vec![
            Target {
                path: only(SOURCE_KEYS)?,
                role: Role::Source,
            },
            Target {
                path: only(DESTINATION_KEYS)?,
                role: Role::Destination,
            },
        ],
    })
}

/// The lane of one call. `[lanes]` wins, then a compensator, then the
/// heuristic. A lane only ever adds restrictions: the security verdict is
/// reached separately and is never relaxed by it.
pub fn classify(
    tool: &str,
    arguments: &Value,
    scope: Scope,
    overrides: &BTreeMap<String, Lane>,
    compensated: bool,
) -> Lane {
    if let Some(&lane) = overrides.get(tool) {
        // A lane that promises undo needs the means to keep the promise.
        return match lane {
            Lane::L1 if fs_targets(tool, arguments, true).is_none() => Lane::L3,
            Lane::L2 if !compensated => Lane::L3,
            lane => lane,
        };
    }
    if compensated {
        Lane::L2
    } else if scope == Scope::Read {
        Lane::L0
    } else if scope == Scope::Write && fs_targets(tool, arguments, false).is_some() {
        Lane::L1
    } else {
        Lane::L3
    }
}

/// In a tainted session nothing runs on the strength of being reversible.
pub fn escalate(lane: Lane, taint: TaintState) -> Lane {
    match (lane, taint) {
        (Lane::L1 | Lane::L2, TaintState::Tainted) => Lane::L3,
        (lane, _) => lane,
    }
}
