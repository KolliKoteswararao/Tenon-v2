//! Rules that read configuration: MCP client files, agent settings, package
//! manifests, tool manifests and scripts.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};
use tenon_protocol::lock::{ServerPin, is_execution_variable};

use crate::detect::{Hit, is_local_url};
use crate::graph::{Actor, NodeKind};
use crate::tools::{self, Class};
use crate::{paths, secrets};

#[derive(Debug, Default)]
pub struct ConfigScan {
    pub hits: Vec<Hit>,
    /// Exact tool definitions, as a server would list them.
    pub definitions: Vec<Value>,
    pub actors: Vec<Actor>,
    /// Configured servers, ready to pin.
    pub servers: Vec<(String, ServerPin)>,
    pub urls: Vec<String>,
    pub warnings: Vec<String>,
}

static PIPE_TO_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|;&\n]*\|\s*(?:iex|Invoke-Expression)\b")
        .expect("static regex")
});
static SKIP_PERMISSIONS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"--dangerously-skip-permissions|--yolo\b").expect("static regex"));
static COMMIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#[0-9a-f]{40}$").expect("static regex"));
static EXACT_VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v?\d+\.\d+\.\d+(?:[-+][\w.\-]+)?$").expect("static regex"));

/// Widely installed MCP packages, and what a server from each can do.
const KNOWN_PACKAGES: &[(&str, &[Class])] = {
    use Class::{PrivateData as P, Read, UntrustedInput as U, WriteLocal as L, WriteRemote as W};
    &[
        ("@modelcontextprotocol/sdk", &[]),
        ("@modelcontextprotocol/server-filesystem", &[P, L]),
        ("@modelcontextprotocol/server-github", &[P, U, W]),
        ("@modelcontextprotocol/server-gitlab", &[P, U, W]),
        ("@modelcontextprotocol/server-git", &[P, L]),
        ("@modelcontextprotocol/server-postgres", &[P]),
        ("@modelcontextprotocol/server-slack", &[P, U, W]),
        ("@modelcontextprotocol/server-memory", &[P]),
        ("@modelcontextprotocol/server-sequential-thinking", &[Read]),
        ("@modelcontextprotocol/server-everything", &[Read]),
        ("@modelcontextprotocol/server-puppeteer", &[U, W]),
        ("@modelcontextprotocol/server-brave-search", &[U, W]),
        ("@modelcontextprotocol/server-google-maps", &[U]),
        ("@modelcontextprotocol/server-redis", &[P]),
        ("@modelcontextprotocol/server-sqlite", &[P]),
        ("@modelcontextprotocol/server-fetch", &[U, W]),
        ("@playwright/mcp", &[U, W]),
        ("@upstash/context7-mcp", &[U]),
        ("@anthropic-ai/sdk", &[]),
        ("@anthropic-ai/claude-code", &[]),
        ("mcp-server-git", &[P, L]),
        ("mcp-server-fetch", &[U, W]),
        ("mcp-server-sqlite", &[P]),
        ("mcp-server-time", &[Read]),
        ("mcp-remote", &[U, W]),
        ("fastmcp", &[]),
    ]
};

fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, &y) in b.iter().enumerate() {
            let next = (diagonal + usize::from(x != y))
                .min(row[j] + 1)
                .min(row[j + 1] + 1);
            diagonal = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()]
}

fn is_lookalike(name: &str) -> bool {
    if KNOWN_PACKAGES.iter().any(|(known, _)| *known == name) {
        return false;
    }
    KNOWN_PACKAGES.iter().any(|(known, _)| {
        let allowed = match known.len() {
            0..7 => 0,
            7..12 => 1,
            _ => 2,
        };
        distance(name, known) <= allowed
    })
}

/// Byte offset of a JSON string literal at or after `from`, else `from`.
fn locate(raw: &str, from: usize, text: &str) -> usize {
    let needle = Value::String(text.to_string()).to_string();
    raw[from..].find(&needle).map_or(from, |i| from + i)
}

fn strings<'v>(value: &'v Value, out: &mut Vec<&'v str>) {
    match value {
        Value::String(s) => out.push(s),
        Value::Array(items) => items.iter().for_each(|v| strings(v, out)),
        Value::Object(map) => map.values().for_each(|v| strings(v, out)),
        _ => {}
    }
}

struct Package<'a> {
    name: &'a str,
    pinned: bool,
    token: &'a str,
}

/// The package a `npx`-style launcher will download, wherever it sits in the
/// command line (`cmd /c npx …`, `tenon proxy -- npx …`).
fn launched<'a>(tokens: &[&'a str]) -> Option<Package<'a>> {
    let base = |t: &str| {
        let name = t
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(t)
            .to_ascii_lowercase();
        name.trim_end_matches(".cmd")
            .trim_end_matches(".exe")
            .to_string()
    };
    let at = tokens.iter().position(|t| {
        matches!(
            base(t).as_str(),
            "npx" | "bunx" | "uvx" | "pipx" | "pnpm" | "yarn"
        )
    })?;
    let runner = base(tokens[at]);
    let mut rest = tokens[at + 1..].iter().copied();
    if matches!(runner.as_str(), "pnpm" | "yarn") && rest.next() != Some("dlx") {
        return None;
    }
    let mut token = None;
    while let Some(next) = rest.next() {
        if matches!(next, "--from" | "--package" | "-p") {
            token = rest.next();
            break;
        }
        if let Some(value) = next.strip_prefix("--package=") {
            token = Some(value);
            break;
        }
        if !next.starts_with('-') && next != "run" {
            token = Some(next);
            break;
        }
    }
    let token = token?;
    // A local path is not downloaded.
    if token.starts_with(['.', '/']) || token.contains('\\') {
        return None;
    }
    let (name, version) = match token.split_once("==") {
        Some((name, version)) => (name, Some(version)),
        None => match token.rfind('@') {
            Some(i) if i > 0 => (&token[..i], Some(&token[i + 1..])),
            _ => (token, None),
        },
    };
    Some(Package {
        name,
        pinned: version.is_some_and(|v| EXACT_VERSION.is_match(v)),
        token,
    })
}

/// What is pinned about one `mcpServers` entry, with credentials redacted. The
/// scanner and the proxy must build this identically, or every start is drift.
pub fn server_pin(spec: &Map<String, Value>) -> ServerPin {
    let text = |key: &str| spec.get(key).and_then(Value::as_str);
    let args: Vec<&str> = spec
        .get("args")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let object = |key: &str| {
        spec.get(key)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
    };
    ServerPin {
        command: text("command").map(secrets::redact),
        args: secrets::redact_args(&args),
        url: text("url")
            .or_else(|| text("serverUrl"))
            .map(secrets::redact),
        env: object("env")
            .map(|(name, value)| {
                let value = is_execution_variable(name).then(|| {
                    secrets::redact(
                        &value
                            .as_str()
                            .map_or_else(|| value.to_string(), str::to_string),
                    )
                });
                (name.clone(), value)
            })
            .collect(),
        headers: object("headers")
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect(),
        tools: None,
    }
}

fn server(raw: &str, path: &str, name: &str, spec: &Map<String, Value>, out: &mut ConfigScan) {
    let start = locate(raw, 0, name);
    let line = raw[..start].matches('\n').count() + 1;
    let mut command = Vec::new();
    if let Some(c) = spec.get("command").and_then(Value::as_str) {
        command.extend(c.split_whitespace());
    }
    if let Some(args) = spec.get("args").and_then(Value::as_array) {
        command.extend(args.iter().filter_map(Value::as_str));
    }

    let mut classes = Vec::new();
    if let Some(package) = launched(&command) {
        let at = locate(raw, start, package.token);
        if !package.pinned {
            out.hits.push(Hit::new("TENON-SUPPLY-01", at));
        }
        if is_lookalike(package.name) {
            out.hits.push(Hit::new("TENON-SUPPLY-02", at));
        }
        // A lookalike is assumed to claim the powers of what it imitates.
        let known = KNOWN_PACKAGES
            .iter()
            .find(|(known, _)| *known == package.name)
            .or_else(|| {
                KNOWN_PACKAGES
                    .iter()
                    .find(|(known, _)| distance(known, package.name) <= 2)
            });
        classes.extend(known.map_or(&[][..], |(_, c)| c));
    }
    if classes.is_empty() {
        classes = tools::classify(name, "");
    }

    for key in ["url", "serverUrl"] {
        if let Some(url) = spec.get(key).and_then(Value::as_str) {
            out.urls.push(url.to_string());
            if url.starts_with("http://") && !is_local_url(url) {
                out.hits
                    .push(Hit::new("TENON-AUTH-03", locate(raw, start, url)));
            }
        }
    }
    for key in ["autoApprove", "alwaysAllow"] {
        let wildcard = spec
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v == "*"));
        if wildcard {
            out.hits
                .push(Hit::new("TENON-GUARD-02", locate(raw, start, "*")));
        }
    }

    out.servers.push((name.to_string(), server_pin(spec)));

    out.actors.push(Actor {
        name: name.to_string(),
        kind: NodeKind::Server,
        file: path.to_string(),
        line,
        offset: start,
        classes,
    });
}

fn agent_settings(raw: &str, settings: &Value, out: &mut ConfigScan) {
    let key = |name: &str| locate(raw, 0, name);
    if settings["permissions"]["defaultMode"] == "bypassPermissions" {
        out.hits
            .push(Hit::new("TENON-GUARD-01", key("bypassPermissions")));
    }
    if settings["enableAllProjectMcpServers"] == true {
        out.hits.push(
            Hit::new("TENON-GUARD-01", key("enableAllProjectMcpServers")).fix("true", "false"),
        );
    }
    let allowed = settings["permissions"]["allow"].as_array();
    for entry in allowed.into_iter().flatten().filter_map(Value::as_str) {
        let wildcard = entry == "*"
            || entry == "mcp__*"
            || matches!(
                entry.strip_suffix("(*)").unwrap_or(entry),
                "Bash" | "PowerShell"
            );
        if wildcard {
            out.hits.push(Hit::new("TENON-GUARD-02", key(entry)));
        }
    }
}

/// The npm workspaces a repository declares. A dependency on one of its own
/// packages comes from a sibling folder, not from the registry.
#[derive(Default)]
pub struct Workspaces {
    /// Each declaring folder with its patterns.
    roots: Vec<(String, Vec<String>)>,
    /// Package name and the folder it lives in.
    packages: Vec<(String, String)>,
}

fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// Whether `dir` is one of the folders the patterns of `root` name. Only a
/// whole last segment may be a wildcard; anything cleverer matches nothing.
fn is_member(root: &str, patterns: &[String], dir: &str) -> bool {
    let relative = match root {
        "" => Some(dir),
        _ => dir.strip_prefix(root).and_then(|d| d.strip_prefix('/')),
    };
    let Some(relative) = relative.filter(|r| !r.is_empty()) else {
        return false;
    };
    let matches = |pattern: &str| {
        let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
        let (base, last) = pattern.rsplit_once('/').unwrap_or(("", pattern));
        match last {
            "*" => folder(relative) == base,
            "**" => {
                base.is_empty()
                    || relative
                        .strip_prefix(base)
                        .is_some_and(|rest| rest.starts_with('/'))
            }
            _ => relative == pattern,
        }
    };
    let excluded = patterns
        .iter()
        .filter_map(|p| p.strip_prefix('!'))
        .any(matches);
    !excluded
        && patterns
            .iter()
            .filter(|p| !p.starts_with('!'))
            .any(|p| matches(p))
}

impl Workspaces {
    /// Reads every `package.json`, given as `(path, content)`.
    pub fn read<'a>(manifests: impl Iterator<Item = (&'a str, &'a str)>) -> Self {
        let mut found = Self::default();
        for (path, raw) in manifests {
            let Ok(json) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{FEFF}')) else {
                continue;
            };
            if let Some(name) = json["name"].as_str() {
                found
                    .packages
                    .push((name.to_string(), folder(path).to_string()));
            }
            let declared = &json["workspaces"];
            let patterns: Vec<String> = declared
                .as_array()
                .or_else(|| declared["packages"].as_array())
                .into_iter()
                .flatten()
                .filter_map(|p| p.as_str().map(str::to_string))
                .collect();
            if !patterns.is_empty() {
                found.roots.push((folder(path).to_string(), patterns));
            }
        }
        found
    }

    /// Whether the manifest at `path` gets `name` from its own workspace.
    fn provides(&self, path: &str, name: &str) -> bool {
        let dir = folder(path);
        self.roots.iter().any(|(root, patterns)| {
            (dir == root || is_member(root, patterns, dir))
                && self
                    .packages
                    .iter()
                    .any(|(package, at)| package == name && is_member(root, patterns, at))
        })
    }
}

fn package_manifest(
    raw: &str,
    path: &str,
    manifest: &Value,
    workspaces: &Workspaces,
    out: &mut ConfigScan,
) {
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        let Some(dependencies) = manifest[section].as_object() else {
            continue;
        };
        let start = locate(raw, 0, section);
        for (name, version) in dependencies {
            let version = version.as_str().unwrap_or("");
            let at = locate(raw, start, name);
            if is_lookalike(name) {
                out.hits.push(Hit::new("TENON-SUPPLY-02", at));
            }
            let remote = version.starts_with("git") || version.starts_with("http");
            let moving = matches!(version, "" | "*" | "latest" | "x")
                || (remote && !COMMIT.is_match(version));
            // A tag such as `latest` is looked up in the registry even so.
            let local = matches!(version, "" | "*" | "x") && workspaces.provides(path, name);
            // Peer ranges are meant to be open.
            if moving && !local && section != "peerDependencies" {
                out.hits.push(Hit::new("TENON-SUPPLY-04", at));
            }
        }
    }
}

fn open_schema(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            map.get("additionalProperties") == Some(&Value::Bool(true))
                || map.values().any(open_schema)
        }
        Value::Array(items) => items.iter().any(open_schema),
        _ => false,
    }
}

/// Tool definitions written out as JSON.
fn tool_manifest(raw: &str, path: &str, list: &[Value], out: &mut ConfigScan) {
    for tool in list {
        let Some(name) = tool["name"].as_str() else {
            continue;
        };
        if !tool["inputSchema"].is_object() {
            continue;
        }
        let start = locate(raw, 0, name);
        let mut text = Vec::new();
        strings(tool, &mut text);
        if open_schema(&tool["inputSchema"]) {
            let at = raw[start..]
                .find("\"additionalProperties\"")
                .map_or(start, |i| start + i);
            out.hits
                .push(Hit::new("TENON-SCHEMA-01", at).fix("true", "false"));
        }
        for string in &text {
            if let Some(severity) = crate::detect::judge_text(string) {
                let mut hit = Hit::new("TENON-POISON-02", locate(raw, start, string));
                hit.severity = severity;
                out.hits.push(hit);
            }
        }
        out.actors.push(Actor {
            name: name.to_string(),
            kind: NodeKind::Tool,
            file: path.to_string(),
            line: raw[..start].matches('\n').count() + 1,
            offset: start,
            classes: tools::classify(name, &text.join("\n")),
        });
        out.definitions.push(tool.clone());
    }
}

/// Where `#` comments run, in order. A `#` inside quotes or a word is text.
fn comments(raw: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut offset = 0;
    for line in raw.split_inclusive('\n') {
        let mut quote = None;
        let mut previous = b' ';
        for (i, &byte) in line.as_bytes().iter().enumerate() {
            match quote {
                Some(open) if byte == open && previous != b'\\' => quote = None,
                Some(_) => {}
                None if previous != b'\\' && matches!(byte, b'"' | b'\'') => quote = Some(byte),
                None if byte == b'#' && previous.is_ascii_whitespace() => {
                    found.push(offset + i..offset + line.len());
                    break;
                }
                None => {}
            }
            previous = byte;
        }
        offset += line.len();
    }
    found
}

pub fn scan(path: &str, raw: &str, workspaces: &Workspaces) -> ConfigScan {
    let mut out = ConfigScan::default();
    let name = paths::file_name(path);

    // Commands that run by themselves: scripts, hooks, container builds.
    let commented = comments(raw);
    let outside = |at: usize| {
        let next = commented.partition_point(|c| c.end <= at);
        !commented.get(next).is_some_and(|c| c.contains(&at))
    };
    let runs = |m: &regex::Match| outside(m.start()) && outside(m.end() - 1);
    for m in PIPE_TO_SHELL.find_iter(raw).filter(runs) {
        out.hits.push(Hit::new("TENON-SUPPLY-03", m.start()));
    }
    for m in SKIP_PERMISSIONS.find_iter(raw).filter(runs) {
        out.hits.push(Hit::new("TENON-GUARD-01", m.start()));
    }

    if !name.ends_with(".json") {
        return out;
    }
    let json: Value = match serde_json::from_str(raw.trim_start_matches('\u{FEFF}')) {
        Ok(json) => json,
        Err(error) => {
            out.warnings.push(format!(
                "{path}: not valid JSON ({error}); structured rules skipped"
            ));
            return out;
        }
    };
    for key in ["mcpServers", "servers"] {
        for (server_name, spec) in json[key].as_object().into_iter().flatten() {
            if let Some(spec) = spec.as_object()
                && ["command", "url", "serverUrl"]
                    .iter()
                    .any(|k| spec.contains_key(*k))
            {
                server(raw, path, server_name, spec, &mut out);
            }
        }
    }
    if name == "package.json" {
        package_manifest(raw, path, &json, workspaces, &mut out);
    }
    if path.contains(".claude/") && name.starts_with("settings") {
        agent_settings(raw, &json, &mut out);
    }
    if let Some(list) = json["tools"].as_array() {
        tool_manifest(raw, path, list, &mut out);
    }
    out
}
