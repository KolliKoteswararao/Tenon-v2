//! Declared inverse calls for external writes. Nothing here is inferred: the
//! inverse tool, what to capture and the arguments all come from `tenon.toml`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tenon_protocol::sanitize::sanitize_value;

use crate::config::CompensatorRule;

/// A captured value longer than this is not an identifier.
const MAX_CAPTURE: usize = 1024;
/// Arguments are kept for a person to read, not in full.
const MAX_ARGUMENT: usize = 2048;
const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "token",
    "secret",
    "apikey",
    "api_key",
    "authorization",
    "cookie",
    "private_key",
    "credential",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CompensatorError {
    #[error("`{0}` could not be captured")]
    Missing(String),
    #[error("the argument template uses `{{{0}}}`, which is not captured")]
    Unknown(String),
}

/// One call's inverse, as stored in its write-ahead frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Inverse {
    pub inverse_tool: String,
    pub capture: BTreeMap<String, String>,
    pub arg_template: BTreeMap<String, Value>,
    /// The original arguments, cleaned and with secrets removed.
    pub args: Value,
    #[serde(default)]
    pub captured: BTreeMap<String, Value>,
}

/// The rule for `tool` on `server`, one naming the server first.
pub fn rule_for<'r>(
    rules: &'r [CompensatorRule],
    server: &str,
    tool: &str,
) -> Option<&'r CompensatorRule> {
    let fits = |named: bool| {
        rules.iter().find(move |r| {
            r.tool == tool
                && match &r.server {
                    Some(name) => named && name == server,
                    None => !named,
                }
        })
    };
    fits(true).or_else(|| fits(false))
}

fn redact(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| {
                    let name = key.to_ascii_lowercase().replace('-', "_");
                    let item = match SECRET_KEYS.iter().any(|s| name.contains(s)) {
                        true => Value::String("[redacted]".into()),
                        false => redact(item),
                    };
                    (key.clone(), item)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redact).collect()),
        Value::String(text) if text.chars().count() > MAX_ARGUMENT => {
            let start: String = text.chars().take(MAX_ARGUMENT).collect();
            Value::String(format!("{start}[cut]"))
        }
        other => other.clone(),
    }
}

/// Only single values: a server must not be able to shape the inverse call.
fn scalar(value: &Value) -> Option<Value> {
    match value {
        Value::String(text) if text.len() <= MAX_CAPTURE => Some(value.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.clone()),
        _ => None,
    }
}

/// Looks in the structured result, then the result itself, then the first text
/// block that is JSON.
fn in_result(result: &Value, pointer: &str) -> Option<Value> {
    let text = || {
        result["content"]
            .as_array()?
            .iter()
            .filter_map(|block| block["text"].as_str())
            .find_map(|text| serde_json::from_str::<Value>(text).ok())
    };
    result["structuredContent"]
        .pointer(pointer)
        .or_else(|| result.pointer(pointer))
        .and_then(scalar)
        .or_else(|| scalar(text()?.pointer(pointer)?))
}

impl Inverse {
    /// Takes what comes from the arguments now, while they are whole.
    pub fn new(rule: &CompensatorRule, arguments: &Value) -> Self {
        let captured = rule
            .capture
            .iter()
            .filter_map(|(name, source)| {
                let pointer = source.strip_prefix("args:")?;
                Some((name.clone(), scalar(arguments.pointer(pointer)?)?))
            })
            .collect();
        Self {
            inverse_tool: rule.inverse_tool.clone(),
            capture: rule.capture.clone(),
            arg_template: rule.arg_template.clone(),
            args: redact(&sanitize_value(arguments).0),
            captured,
        }
    }

    /// Takes what comes from the result. Fails if anything is still missing.
    pub fn capture(&mut self, result: &Value) -> Result<(), CompensatorError> {
        for (name, source) in &self.capture {
            if source.starts_with("args:") {
                continue;
            }
            let pointer = source.strip_prefix("result:").unwrap_or(source);
            if let Some(value) = in_result(result, pointer) {
                self.captured.insert(name.clone(), value);
            }
        }
        match self
            .capture
            .keys()
            .find(|k| !self.captured.contains_key(*k))
        {
            Some(missing) => Err(CompensatorError::Missing(missing.clone())),
            None => Ok(()),
        }
    }
}

/// `{name}`, where the name is a plain identifier.
fn placeholder(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix('{')?;
    let (name, rest) = rest.split_once('}')?;
    let identifier =
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    identifier.then_some((name, rest))
}

fn lookup<'i>(inverse: &'i Inverse, name: &str) -> Result<&'i Value, CompensatorError> {
    if !inverse.capture.contains_key(name) {
        return Err(CompensatorError::Unknown(name.to_string()));
    }
    inverse
        .captured
        .get(name)
        .ok_or_else(|| CompensatorError::Missing(name.to_string()))
}

fn fill(value: &Value, inverse: &Inverse) -> Result<Value, CompensatorError> {
    Ok(match value {
        Value::String(text) => {
            // A lone placeholder keeps the captured value's type.
            if let Some((name, "")) = placeholder(text) {
                return lookup(inverse, name).cloned();
            }
            let mut out = String::new();
            let mut rest = text.as_str();
            while let Some(at) = rest.find('{') {
                out.push_str(&rest[..at]);
                rest = &rest[at..];
                match placeholder(rest) {
                    Some((name, after)) => {
                        match lookup(inverse, name)? {
                            Value::String(found) => out.push_str(found),
                            found => out.push_str(&found.to_string()),
                        }
                        rest = after;
                    }
                    None => {
                        out.push('{');
                        rest = &rest[1..];
                    }
                }
            }
            out.push_str(rest);
            Value::String(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| fill(item, inverse))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| Ok((key.clone(), fill(item, inverse)?)))
                .collect::<Result<_, CompensatorError>>()?,
        ),
        other => other.clone(),
    })
}

/// The arguments of the inverse call.
pub fn render(inverse: &Inverse) -> Result<Value, CompensatorError> {
    // Every declared capture must be there, used by the template or not.
    if let Some(missing) = inverse
        .capture
        .keys()
        .find(|k| !inverse.captured.contains_key(*k))
    {
        return Err(CompensatorError::Missing(missing.clone()));
    }
    let filled: Map<String, Value> = inverse
        .arg_template
        .iter()
        .map(|(key, item)| Ok((key.clone(), fill(item, inverse)?)))
        .collect::<Result<_, CompensatorError>>()?;
    Ok(Value::Object(filled))
}
