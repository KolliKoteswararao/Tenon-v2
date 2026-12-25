//! Credential detection, and the redaction applied to everything reported.

use std::ops::Range;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use regex::Regex;
use serde_json::Value;

/// Provider key formats that identify themselves.
static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|\bsk-[A-Za-z0-9]{40,}",
        r"|sk-svcacct-[A-Za-z0-9_\-]{20,}|sk-admin-[A-Za-z0-9_\-]{20,}",
        // A JSON Web Token: header and claims are both base64 of `{"`.
        r"|\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}",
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

/// `NAME=value` and `name: value` with nothing quoted, one per line. Group 1 is
/// the name, group 2 the value. No brackets or commas, so code is not matched.
static UNQUOTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?im)^[ \t]*(?:export[ \t]+|-[ \t]+)?",
        r"([A-Z0-9_.\-]*(?:key|secret|password|passwd|token|credential)[A-Z0-9_\-]*)",
        r#"[ \t]*[:=][ \t]*([^\s"'#(){}\[\],;]{12,})[ \t]*(?:#.*)?\r?$"#,
    ))
    .expect("static regex")
});

/// A quoted run long and varied enough to be a key, whatever it is named.
static LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`]([A-Za-z0-9+/_\-]{24,}={0,2})["'`]"#).expect("static regex")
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
        "sample",
        "insert",
        "redacted",
        "todo",
        "****",
        "....",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

/// Whether `value` is, in its entirety, a Supabase `anon` JWT. Anything that
/// cannot be read, or that mentions `service_role` at all, is not.
fn is_public_anon_key(value: &str) -> bool {
    let mut parts = value.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(claims) = serde_json::from_str::<Value>(text) else {
        return false;
    };
    claims["role"] == "anon"
        && claims["iss"]
            .as_str()
            .is_some_and(|issuer| issuer == "supabase" || issuer == "supabase-demo")
        && !text.contains("service_role")
}

/// Offsets of provider-format tokens, and the rule each one falls under.
pub fn tokens(text: &str) -> Vec<(&'static str, usize)> {
    TOKEN
        .find_iter(text)
        .filter(|m| !is_placeholder(m.as_str()))
        .map(|m| {
            let rule = if is_public_anon_key(m.as_str()) {
                "TENON-SECRET-03"
            } else {
                "TENON-SECRET-01"
            };
            (rule, m.start())
        })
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

/// Whether a secret-looking name in fact describes where or what a secret is.
fn describes(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let suffix = [
        "header",
        "name",
        "url",
        "type",
        "field",
        "path",
        "file",
        "endpoint",
        "param",
        "prefix",
        "_id",
        "regex",
        "pattern",
        "arn",
        "characters",
        "charset",
        "chars",
    ]
    .iter()
    .any(|s| name.ends_with(s));
    // Paging markers are handed to every caller; they open nothing.
    let plain: String = name.chars().filter(char::is_ascii_alphanumeric).collect();
    let paging = [
        "pagetoken",
        "pagination",
        "cursor",
        "continuation",
        "synctoken",
    ]
    .iter()
    .any(|s| plain.contains(s))
        || plain.starts_with("nexttoken");
    suffix || paging
}

/// `eyJ….legacy-anon-key.signature`: words where a token has bytes.
fn is_stand_in_jwt(value: &str) -> bool {
    let words = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || matches!(b, b'-' | b'_'))
    };
    matches!(
        value.split('.').collect::<Vec<_>>()[..],
        [header, payload, signature]
            if header.starts_with("eyJ") && words(payload) && words(signature)
    )
}

fn is_secret_value(value: &str) -> bool {
    !value.starts_with(['$', '<', '{', '%'])
        // Made to be handed to every browser.
        && !value.starts_with("sb_publishable_")
        && !is_placeholder(value)
        && !is_public_anon_key(value)
        && !is_stand_in_jwt(value)
}

/// Ranges of values assigned to secret-looking names.
pub fn assignments(text: &str) -> Vec<Range<usize>> {
    ASSIGNMENT
        .captures_iter(text)
        .filter_map(|c| {
            let value = c.get(2)?;
            (!describes(&c[1]) && is_secret_value(value.as_str()) && looks_random(value.as_str()))
                .then(|| value.range())
        })
        .collect()
}

/// The same for `.env` and YAML, where the value is written bare.
pub fn unquoted_assignments(text: &str) -> Vec<Range<usize>> {
    UNQUOTED
        .captures_iter(text)
        .filter_map(|c| {
            let value = c.get(2)?;
            let found = value.as_str();
            let mixed = found.bytes().any(|b| b.is_ascii_digit())
                && found.bytes().any(|b| b.is_ascii_alphabetic());
            let elsewhere = found.contains("://")
                || found.starts_with(['/', '.', '~', '*', '&', '!'])
                || found.starts_with("arn:");
            (!describes(&c[1]) && is_secret_value(found) && mixed && !elsewhere)
                .then(|| value.range())
        })
        .collect()
}

/// Bits of information per character.
fn entropy(value: &str) -> f64 {
    let mut counts = [0u32; 256];
    for byte in value.bytes() {
        counts[usize::from(byte)] += 1;
    }
    let length = value.len() as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = f64::from(n) / length;
            -p * p.log2()
        })
        .sum()
}

fn high_entropy(value: &str) -> bool {
    let has = |f: fn(&u8) -> bool| value.bytes().any(|b| f(&b));
    has(u8::is_ascii_digit)
        && has(u8::is_ascii_lowercase)
        && has(u8::is_ascii_uppercase)
        && entropy(value) >= 4.0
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

/// [`redact`], plus any quoted literal random enough to be a key. For code
/// quoted back in reports, where hiding too much costs nothing.
pub fn redact_snippet(line: &str) -> String {
    let literals = LITERAL
        .captures_iter(line)
        .filter_map(|c| c.get(1))
        .filter(|m| high_entropy(m.as_str()))
        .map(|m| m.range())
        .collect();
    replace(line, literals)
}

/// Replaces every credential in `line`.
pub fn redact(line: &str) -> String {
    replace(line, Vec::new())
}

fn replace(line: &str, mut ranges: Vec<Range<usize>>) -> String {
    ranges.extend(TOKEN.find_iter(line).map(|m| m.range()));
    ranges.extend(assignments(line));
    ranges.extend(unquoted_assignments(line));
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
