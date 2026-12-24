//! The two eras of MCP, shared with the shield.
//!
//! From 2026-07-28 there is no `initialize` and no session: every request
//! names its protocol version and capabilities in `params._meta`, and over HTTP
//! repeats the method and target in headers. Servers up to 2025-11-25 know none
//! of that. A message carrying the version in `_meta` is of the new era.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};

use crate::rpc;

pub const STATELESS: &str = "2026-07-28";
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";
pub const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";
pub const META_SUBSCRIPTION: &str = "io.modelcontextprotocol/subscriptionId";

pub const DISCOVER: &str = "server/discover";
pub const LISTEN: &str = "subscriptions/listen";

pub const H_VERSION: &str = "mcp-protocol-version";
pub const H_METHOD: &str = "mcp-method";
pub const H_NAME: &str = "mcp-name";
const H_PARAM: &str = "mcp-param-";

pub const HEADER_MISMATCH: i64 = -32020;
const MISSING_CAPABILITY: i64 = -32021;
const UNSUPPORTED_VERSION: i64 = -32022;

/// The protocol version a new-era message names. `None` for the older era.
pub fn version(message: &Value) -> Option<&str> {
    message["params"]["_meta"][META_VERSION].as_str()
}

/// What a client says about itself on every request, to repeat on requests the
/// gateway makes on its behalf. Per-request extras such as a progress token
/// are left behind.
pub fn client_meta(message: &Value) -> Option<Value> {
    version(message)?;
    let meta = message["params"]["_meta"].as_object()?;
    let kept: Map<String, Value> = [META_VERSION, META_CAPABILITIES, META_CLIENT]
        .iter()
        .filter_map(|key| Some((key.to_string(), meta.get(*key)?.clone())))
        .collect();
    Some(Value::Object(kept))
}

/// Whether `reply` answers `server/discover` the way a new-era server does.
pub fn discovered(reply: &Value) -> bool {
    reply["result"]["supportedVersions"].is_array()
}

/// An error only a new-era server sends: it must not be greeted the old way.
pub fn modern_error(reply: &Value) -> bool {
    matches!(
        reply["error"]["code"].as_i64(),
        Some(HEADER_MISMATCH | MISSING_CAPABILITY | UNSUPPORTED_VERSION)
    )
}

/// What a request is about, as `Mcp-Name` carries it.
pub fn target(message: &Value) -> Option<&str> {
    match rpc::method(message)? {
        "tools/call" | "prompts/get" => message["params"]["name"].as_str(),
        "resources/read" => message["params"]["uri"].as_str(),
        _ => None,
    }
}

/// A value that cannot travel as a plain header goes as base64.
pub fn encode(value: &str) -> String {
    let plain = value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && value.trim() == value
        && !(value.starts_with("=?base64?") && value.ends_with("?="));
    match plain {
        true => value.to_string(),
        false => format!("=?base64?{}?=", STANDARD.encode(value)),
    }
}

fn decode(value: &str) -> Option<String> {
    let Some(inner) = value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
    else {
        return Some(value.to_string());
    };
    String::from_utf8(STANDARD.decode(inner).ok()?).ok()
}

/// Which tool arguments a server wants repeated as `Mcp-Param-*` headers,
/// learnt from its tool definitions.
#[derive(Debug, Default, Clone)]
pub struct ParamHeaders {
    tools: HashMap<String, Vec<(String, Vec<String>)>>,
}

/// A header name token, as RFC 9110 has it.
fn token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn annotations(schema: &Value, path: &mut Vec<String>, out: &mut Vec<(String, Vec<String>)>) {
    let Some(properties) = schema["properties"].as_object() else {
        return;
    };
    for (key, property) in properties {
        path.push(key.clone());
        if let Some(name) = property["x-mcp-header"].as_str().filter(|n| token(n)) {
            out.push((
                format!("{H_PARAM}{}", name.to_ascii_lowercase()),
                path.clone(),
            ));
        }
        if path.len() < 16 {
            annotations(property, path, out);
        }
        path.pop();
    }
}

impl ParamHeaders {
    /// Reads a page of `tools/list`.
    pub fn learn(&mut self, tools: &[Value]) {
        for tool in tools {
            let Some(name) = tool["name"].as_str() else {
                continue;
            };
            let mut found = Vec::new();
            annotations(&tool["inputSchema"], &mut Vec::new(), &mut found);
            match found.is_empty() {
                true => self.tools.remove(name),
                false => self.tools.insert(name.to_string(), found),
            };
        }
    }

    fn for_call(&self, message: &Value) -> Vec<(String, String)> {
        if rpc::method(message) != Some("tools/call") {
            return Vec::new();
        }
        let Some(wanted) = target(message).and_then(|tool| self.tools.get(tool)) else {
            return Vec::new();
        };
        wanted
            .iter()
            .filter_map(|(header, path)| {
                let mut value = &message["params"]["arguments"];
                for key in path {
                    value = &value[key];
                }
                let text = match value {
                    Value::String(text) => encode(text),
                    Value::Bool(flag) => flag.to_string(),
                    Value::Number(number) if !number.is_f64() => number.to_string(),
                    _ => return None,
                };
                Some((header.clone(), text))
            })
            .collect()
    }
}

/// The headers an HTTP request for this message must carry. Empty for the
/// older era, whose headers come from its session.
pub fn headers(message: &Value, params: &ParamHeaders) -> Vec<(String, String)> {
    let (Some(version), Some(method)) = (version(message), rpc::method(message)) else {
        return Vec::new();
    };
    let mut out = vec![
        (H_VERSION.to_string(), version.to_string()),
        (H_METHOD.to_string(), method.to_string()),
    ];
    if let Some(target) = target(message) {
        out.push((H_NAME.to_string(), encode(target)));
    }
    out.extend(params.for_call(message));
    out
}

/// Why the headers of a new-era request do not say what its body says.
pub fn mismatch(get: impl Fn(&str) -> Option<String>, message: &Value) -> Option<&'static str> {
    let version = version(message)?;
    let method = rpc::method(message)?;
    rpc::id(message)?;
    if get(H_VERSION).as_deref() != Some(version) {
        return Some("MCP-Protocol-Version does not match the request");
    }
    if get(H_METHOD).as_deref() != Some(method) {
        return Some("Mcp-Method does not match the request");
    }
    let target = target(message)?;
    (get(H_NAME).and_then(|v| decode(&v)).as_deref() != Some(target))
        .then_some("Mcp-Name does not match the request")
}

/// The HTTP status a new-era server answers this reply with.
pub fn status(reply: &Value) -> u16 {
    match reply["error"]["code"].as_i64() {
        Some(-32601) => 404,
        Some(-32602 | HEADER_MISMATCH | MISSING_CAPABILITY | UNSUPPORTED_VERSION) => 400,
        _ => 200,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn header_values_survive_the_round_trip() {
        for text in ["eu", "süd", " padded ", "a\nb", "=?base64?x?=", ""] {
            assert_eq!(decode(&encode(text)).as_deref(), Some(text));
        }
        assert_eq!(encode("eu-west 1"), "eu-west 1");
        assert!(encode("=?base64?eA==?=").starts_with("=?base64?PT9"));
    }

    #[test]
    fn a_hostile_header_name_is_not_learnt() {
        let mut params = ParamHeaders::default();
        params.learn(&[json!({"name": "t", "inputSchema": {"properties": {
            "a": {"type": "string", "x-mcp-header": "X\r\nHost"}}}})]);
        let call = json!({"id": 1, "method": "tools/call",
            "params": {"name": "t", "arguments": {"a": "v"}, "_meta": {META_VERSION: STATELESS}}});
        assert!(
            headers(&call, &params)
                .iter()
                .all(|(n, _)| !n.starts_with(H_PARAM))
        );
    }
}
