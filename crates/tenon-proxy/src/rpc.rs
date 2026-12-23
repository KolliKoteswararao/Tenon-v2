//! JSON-RPC helpers shared with the shield.

use serde_json::{Value, json};

/// Request ids the gateway uses for its own calls. Peers may not use them.
pub const INTERNAL_ID: &str = "tenon-int-";

/// Policy refusals.
pub const BLOCKED: i64 = -32001;
pub const INVALID: i64 = -32600;

pub fn error(id: &Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

pub fn result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub fn method(message: &Value) -> Option<&str> {
    message.get("method").and_then(Value::as_str)
}

/// The id of a message that carries one.
pub fn id(message: &Value) -> Option<&Value> {
    message.get("id").filter(|id| !id.is_null())
}

/// A message nothing may forward. Without an id there is no request to judge or
/// answer, so only a notification travels that way: an id-less `tools/call` is
/// still executed by lenient servers. A `method` that is not a string is read
/// differently by different parsers.
pub fn must_drop(message: &Value) -> bool {
    let malformed = message.get("method").is_some_and(|m| !m.is_string());
    let notification = method(message).is_some_and(|m| m.starts_with("notifications/"));
    malformed || (id(message).is_none() && !notification)
}

/// Every string in a value, with the key it sits under.
pub fn strings<'v>(value: &'v Value, key: &'v str, out: &mut Vec<(&'v str, &'v str)>) {
    match value {
        Value::String(text) => out.push((key, text)),
        Value::Array(items) => items.iter().for_each(|item| strings(item, key, out)),
        Value::Object(map) => map.iter().for_each(|(k, item)| strings(item, k, out)),
        _ => {}
    }
}

/// Whether anything in a server's answer gives the model orders.
pub fn carries_injection(message: &Value) -> bool {
    let mut found = Vec::new();
    strings(message, "", &mut found);
    found.iter().any(|(_, text)| {
        tenon_scanner::detect::is_injection(&tenon_protocol::sanitize::strip_hidden(text).0)
    })
}
