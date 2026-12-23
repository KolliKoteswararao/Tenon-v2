//! Tools declared by a repository and what each can do.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::lex::Lang;
use crate::source::Source;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Class {
    PrivateData,
    UntrustedInput,
    WriteLocal,
    WriteRemote,
    Shell,
    Read,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tool {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub classes: Vec<Class>,
}

static CLASSIFIERS: LazyLock<Vec<(Class, Regex)>> = LazyLock::new(|| {
    [
        (Class::PrivateData, r"(?i)read_?file|read_?dir|list_?dir|\bopen\(|\bSELECT\b|\.query\(|process\.env|os\.environ|get_?secret|read_?document|database"),
        (Class::UntrustedInput, r"(?i)(?:get|read|list|search|fetch)_?\w*(?:issue|comment|e?mail|inbox|pull_?request)|issues\.get|web_?page|scrape|browse|search_?web|\bfetch\(|requests\.get|httpx\.get|axios\.get"),
        (Class::WriteLocal, r#"(?i)write_?file|append_?file|delete_?file|\bunlink|open\([^)\n]*["']w"#),
        (Class::WriteRemote, r#"(?i)method["']?\s*:\s*["']POST|\.post\(|send_?(?:e?mail|message)|mailer\.send|create_?(?:issue|comment|pull|pr\b|gist)|webhook|upload|publish"#),
        (Class::Shell, r"\bexec(?:Sync|File|FileSync)?\(|\bspawn(?:Sync)?\(|\bsubprocess\.|\bos\.system|Command::new|exec\.Command"),
    ]
    .into_iter()
    .map(|(class, pattern)| (class, Regex::new(pattern).expect("static regex")))
    .collect()
});

/// Classes suggested by a tool's name and body.
pub fn classify(name: &str, body: &str) -> Vec<Class> {
    let mut classes: Vec<Class> = CLASSIFIERS
        .iter()
        .filter(|(_, regex)| regex.is_match(name) || regex.is_match(body))
        .map(|(class, _)| *class)
        .collect();
    if classes.is_empty() {
        classes.push(Class::Read);
    }
    classes
}

static JS_TOOL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\.(?:tool|registerTool)|\bNewTool)\s*\(\s*["'`]([^"'`\n]+)["'`]"#)
        .expect("static regex")
});
static PY_TOOL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*@\w+\.tool\b[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async\s+)?def\s+(\w+)")
        .expect("static regex")
});
static RS_TOOL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"#\[tool\b[^\n]*\]\s*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)").expect("static regex")
});

/// The end of the Python function whose decorator starts at `start`.
fn python_block(code: &str, start: usize, after_def: usize) -> usize {
    let line_start = code[..start].rfind('\n').map_or(0, |i| i + 1);
    let indent =
        code[line_start..].len() - code[line_start..].trim_start_matches([' ', '\t']).len();
    let mut stop = code[after_def..]
        .find('\n')
        .map_or(code.len(), |i| after_def + i + 1);
    for line in code[stop..].split_inclusive('\n') {
        let text = line.trim_start();
        // A closing bracket at the margin still belongs to the signature.
        if !text.is_empty() && line.len() - text.len() <= indent && !text.starts_with(')') {
            break;
        }
        stop += line.len();
    }
    stop
}

pub fn declared(s: &Source, line_of: &dyn Fn(usize) -> usize) -> Vec<Tool> {
    if !s.mcp {
        return Vec::new();
    }
    let regex = match s.lang {
        Lang::Js | Lang::Go => &*JS_TOOL,
        Lang::Python => &*PY_TOOL,
        Lang::Rust => &*RS_TOOL,
    };
    regex
        .captures_iter(&s.nc)
        .filter_map(|c| {
            let (whole, name) = (c.get(0)?, c.get(1)?);
            // Skip text that only looks like a registration inside a string.
            let at = whole.start() + whole.as_str().len() - whole.as_str().trim_start().len();
            if !s.in_code(at) {
                return None;
            }
            let end = match s.lang {
                Lang::Js | Lang::Go => s.args(whole.start()).map_or(s.code.len(), |a| a.end),
                Lang::Python => python_block(&s.code, at, whole.end()),
                Lang::Rust => {
                    let open = s.code[whole.end()..].find('{').map(|i| whole.end() + i);
                    open.map_or(s.code.len(), |o| s.closing(o, b'{', b'}'))
                }
            };
            Some(Tool {
                name: name.as_str().to_string(),
                file: s.path.to_string(),
                line: line_of(at),
                classes: classify(name.as_str(), &s.nc[whole.start()..end.max(whole.end())]),
            })
        })
        .collect()
}
