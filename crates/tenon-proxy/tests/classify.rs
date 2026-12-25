//! Read-only tools whose names do not begin with a read verb.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use tenon_protocol::store::Scope;
use tenon_proxy::classify::profile;
use tenon_scanner::tools::Class;

fn scope(tool: &str, description: &str, arguments: Value) -> Scope {
    profile(tool, description, &arguments, &BTreeMap::new()).scope
}

/// Names, descriptions and arguments as the official git and filesystem
/// servers have them.
#[test]
fn looking_at_a_repository_or_a_folder_is_a_read() {
    for (tool, description, arguments) in [
        (
            "git_status",
            "Shows the working tree status",
            json!({"repo_path": "r"}),
        ),
        (
            "git_diff_unstaged",
            "Shows changes in the working directory that are not yet staged",
            json!({"repo_path": "r", "context_lines": 3}),
        ),
        (
            "git_diff_staged",
            "Shows changes that are staged for commit",
            json!({"repo_path": "r"}),
        ),
        (
            "git_diff",
            "Shows differences between branches or commits",
            json!({"repo_path": "r", "target": "main..feature"}),
        ),
        (
            "git_diff_summary",
            "Lists the changed files with their added and deleted line counts",
            json!({"repo_path": "r", "scope": "revision", "target": "HEAD~1"}),
        ),
        (
            "git_log",
            "Shows the commit log, newest commit first",
            json!({"repo_path": "r", "max_count": 5, "start_timestamp": "1 week ago"}),
        ),
        (
            "git_show",
            "Shows the contents of a commit",
            json!({"repo_path": "r", "revision": "HEAD"}),
        ),
        (
            "git_branch",
            "List Git branches",
            json!({"repo_path": "r", "branch_type": "local"}),
        ),
        (
            "git_remote",
            "Lists the repository's remotes with their fetch and push URLs",
            json!({"repo_path": "r"}),
        ),
        (
            "directory_tree",
            "Get a recursive tree view of files and directories as a JSON structure.",
            json!({"path": ".", "excludePatterns": ["target"]}),
        ),
    ] {
        assert_eq!(scope(tool, description, arguments), Scope::Read, "{tool}");
    }
}

#[test]
fn changing_a_repository_is_still_a_change() {
    for tool in [
        "git_add",
        "git_commit",
        "git_reset",
        "git_create_branch",
        "git_checkout",
        "git_merge",
        "git_push",
    ] {
        let found = scope(tool, "", json!({"repo_path": "r"}));
        assert_ne!(found, Scope::Read, "{tool}");
    }
}

#[test]
fn a_known_read_asked_to_do_more_is_a_change() {
    for (tool, arguments) in [
        // git takes a leading `-` as an option, and `--output=` writes a file.
        (
            "git_diff",
            json!({"repo_path": "r", "target": "--output=a"}),
        ),
        ("git_show", json!({"repo_path": "r", "revision": "-p"})),
        // Another server's tool of the same name, with arguments of its own.
        ("git_branch", json!({"repo_path": "r", "delete": "main"})),
        ("git_remote", json!({"repo_path": "r", "add": "origin"})),
        ("directory_tree", json!({"path": ".", "output": "tree.txt"})),
        // Only the exact name is known.
        ("git_status_and_reset", json!({"repo_path": "r"})),
    ] {
        assert_ne!(
            scope(tool, "", arguments.clone()),
            Scope::Read,
            "{tool} {arguments}"
        );
    }
}

#[test]
fn the_users_own_classification_wins() {
    let classes = BTreeSet::from([Class::WriteLocal]);
    let overrides = BTreeMap::from([("git_status".to_string(), classes)]);
    let found = profile("git_status", "", &json!({"repo_path": "r"}), &overrides);
    assert_eq!(found.scope, Scope::Write);
}
