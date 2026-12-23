//! Credential detection, and the redaction applied to everything reported.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

/// Provider key formats that identify themselves.
static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|\bsk-[A-Za-z0-9]{40,}",
        r"|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|\bAKIA[0-9A-Z]{16}\b",
        r"|xox[baprs]-[A-Za-z0-9\-]{20,}|AIza[0-9A-Za-z_\-]{35}|[sr]k_live_[0-9a-zA-Z]{20,}",
    ))
    .expect("static regex")
});

static PRIVATE_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----").expect("static regex"));

static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)([A-Z0-9_\-]*(?:api[_\-]?key|secret|password|passwd|token|credential)[A-Z0-9_\-]*)"#,
        r#"["']?\s*[:=]\s*["']([^"'\s]{12,})["']"#,
    ))
    .expect("static regex")
});

/// Credentials in command lines and URLs, where nothing is quoted. Group 1 is
/// the secret.
static ARGUMENTS: LazyLock<[Regex; 4]> = LazyLock::new(|| {
    [
        // `scheme://user:password@host`
        r#"://([^/\s"'@?#]+:[^/\s"'@?#]+)@"#,
        // `--api-key x`, `--token=x`, `"--password", "x"`
        r#"(?i)--?[\w\-]*(?:key|secret|token|passw\w*|pwd|credential|auth)(?:=|"?\s*,\s*"|\s+)([^\s"',\]&$\-][^\s"',\]&]*)"#,
        // `?access_token=x`, `API_KEY=x`
        r#"(?i)(?:[?&]|\b)[\w\-]*(?:key|secret|token|passw\w*|pwd|credential)=([^\s"',\]&$\[][^\s"',\]&]*)"#,
        // `Authorization: Bearer x`
        r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/\-]*[0-9][A-Za-z0-9._~+/=\-]*)",
    ]
    .map(|pattern| Regex::new(pattern).expect("static regex"))
});

static SECRET_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^--?[\w\-]*(?:key|secret|token|passw\w*|pwd|credential|auth)$")
        .expect("static regex")
});

fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "xxxx",
        "example",
        "your",
        "dummy",
        "fake",
        "placeholder",
        "changeme",
        "replace",
        "****",
        "....",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

/// Offsets of provider-format tokens.
pub fn tokens(text: &str) -> Vec<usize> {
    TOKEN
        .find_iter(text)
        .filter(|m| !is_placeholder(m.as_str()))
        .map(|m| m.start())
        .collect()
}

pub fn private_keys(text: &str) -> Vec<usize> {
    PRIVATE_KEY.find_iter(text).map(|m| m.start()).collect()
}

fn looks_random(value: &str) -> bool {
    let has = |f: fn(&u8) -> bool| value.bytes().any(|b| f(&b));
    let digit = has(u8::is_ascii_digit);
    let mixed_case = has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase);
    let long_key = value.len() >= 24 && value.bytes().all(|b| b.is_ascii_alphanumeric());
    digit && (mixed_case || long_key)
}

/// Ranges of values assigned to secret-looking names.
pub fn assignments(text: &str) -> Vec<Range<usize>> {
    ASSIGNMENT
        .captures_iter(text)
        .filter_map(|c| {
            let name = c[1].to_ascii_lowercase();
            let value = c.get(2)?;
            let describes = [
                "header", "name", "url", "type", "field", "path", "file", "endpoint", "param",
                "prefix", "_id", "regex", "pattern",
            ]
            .iter()
            .any(|s| name.ends_with(s));
            let reference = value.as_str().starts_with(['$', '<', '{', '%']);
            (!describes
                && !reference
                && !is_placeholder(value.as_str())
                && looks_random(value.as_str()))
            .then(|| value.range())
        })
        .collect()
}

/// Redacts an argument list, including a value that follows a secret flag.
pub fn redact_args(args: &[&str]) -> Vec<String> {
    let mut secret_next = false;
    args.iter()
        .map(|arg| {
            let is_value = secret_next && !arg.starts_with(['-', '$']);
            secret_next = SECRET_FLAG.is_match(arg);
            if is_value {
                "[REDACTED]".to_string()
            } else {
                redact(arg)
            }
        })
        .collect()
}

/// Replaces every credential in `line`.
pub fn redact(line: &str) -> String {
    let mut ranges: Vec<Range<usize>> = TOKEN.find_iter(line).map(|m| m.range()).collect();
    ranges.extend(assignments(line));
    for pattern in ARGUMENTS.iter() {
        let found = pattern.captures_iter(line).filter_map(|c| c.get(1));
        // `${VAR}` names a secret without containing it.
        ranges.extend(
            found
                .filter(|m| !m.as_str().starts_with('$'))
                .map(|m| m.range()),
        );
    }
    ranges.sort_by_key(|r| r.start);
    let mut out = String::with_capacity(line.len());
    let mut copied = 0;
    for range in ranges {
        if range.start >= copied {
            out.push_str(&line[copied..range.start]);
            out.push_str("[REDACTED]");
        }
        copied = copied.max(range.end);
    }
    out.push_str(&line[copied..]);
    out
}
