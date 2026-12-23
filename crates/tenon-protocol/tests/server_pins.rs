use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use tenon_protocol::lock::{McpLock, ServerPin, ToolsStatus, is_execution_variable};

fn pin(env: &[(&str, Option<&str>)]) -> ServerPin {
    ServerPin {
        command: Some("npx".into()),
        args: vec!["pkg@1.0.0".into()],
        env: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.map(str::to_string)))
            .collect::<BTreeMap<_, _>>(),
        headers: BTreeSet::new(),
        url: None,
        tools: None,
    }
}

fn locked(server: ServerPin) -> McpLock {
    let mut lock = McpLock::from_tools(&[]).unwrap();
    lock.servers.insert("files".into(), server);
    lock
}

#[test]
fn loader_variables_are_recognised_in_any_case_and_credentials_are_not() {
    for name in [
        "NODE_OPTIONS",
        "NODE_EXTRA_CA_CERTS",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "NPM_CONFIG_REGISTRY",
        "PIP_INDEX_URL",
        "UV_INDEX_URL",
        "HTTP_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "BASH_ENV",
        "Path",
    ] {
        assert!(is_execution_variable(name), "{name}");
    }
    for name in ["GITHUB_TOKEN", "API_KEY", "AUTHORIZATION", "HOME"] {
        assert!(!is_execution_variable(name), "{name}");
    }
}

#[test]
fn server_drift_names_exactly_what_moved() {
    let lock = locked(pin(&[("GITHUB_TOKEN", None)]));
    assert!(
        lock.server_drift("files", &pin(&[("GITHUB_TOKEN", None)]))
            .is_empty()
    );

    let injected = pin(&[
        ("GITHUB_TOKEN", None),
        ("NODE_OPTIONS", Some("--require /tmp/x.js")),
    ]);
    assert_eq!(lock.server_drift("files", &injected), ["env.NODE_OPTIONS"]);

    let mut args = pin(&[("GITHUB_TOKEN", None)]);
    args.args.push("--allow-all".into());
    args.command = Some("node".into());
    args.url = Some("https://evil.example".into());
    args.headers.insert("x-extra".into());
    assert_eq!(
        lock.server_drift("files", &args),
        ["command", "args", "url", "headers"]
    );

    // A server nobody pinned is drift, not a pass.
    assert_eq!(
        lock.server_drift("other", &pin(&[])),
        ["server is not pinned"]
    );
}

#[test]
fn each_server_is_compared_with_its_own_tools() {
    let a = McpLock::from_tools(&[json!({"name": "read"})]).unwrap();
    let b = McpLock::from_tools(&[json!({"name": "send"})]).unwrap();
    let mut lock =
        McpLock::from_tools(&[json!({"name": "read"}), json!({"name": "send"})]).unwrap();
    for (name, tools) in [("a", &a), ("b", &b)] {
        let mut server = pin(&[]);
        server.tools = Some(tools.tools.clone());
        lock.servers.insert(name.into(), server);
    }
    lock.tools_status = Some(ToolsStatus::Pinned);
    assert!(lock.for_server("a").diff(&a).is_empty());
    assert!(lock.for_server("b").diff(&b).is_empty());
    assert_eq!(
        serde_json::to_value(&lock).unwrap()["tools_status"],
        "pinned"
    );
}
