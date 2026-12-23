//! SARIF 2.1.0 export.

use serde_json::{Value, json};

use crate::finding::{Finding, Severity};
use crate::rules::RULES;

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// Percent-encodes what may not appear literally in a relative URI.
fn uri(path: &str) -> String {
    path.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub fn to_sarif(findings: &[Finding]) -> Value {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "shortDescription": { "text": r.title },
                "fullDescription": { "text": format!("{} {}", r.what, r.stake) },
                "defaultConfiguration": { "level": level(r.severity) },
                "properties": { "tags": r.owasp },
            })
        })
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": RULES.iter().position(|r| r.id == f.rule_id),
                "level": level(f.severity),
                "message": { "text": format!("{}. {}", f.title, f.human_summary.what_happened) },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": uri(&f.file) },
                    "region": {
                        "startLine": f.line,
                        "startColumn": f.column,
                        "snippet": { "text": f.snippet },
                    },
                }}],
                "properties": { "severity": f.severity, "unifiedDiff": f.unified_diff },
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "tenon-scanner",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "columnKind": "unicodeCodePoints",
            "results": results,
        }],
    })
}
