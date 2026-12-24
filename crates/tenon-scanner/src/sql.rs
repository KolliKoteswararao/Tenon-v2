//! SQL assembled from a function's arguments (TENON-EXEC-05).
//!
//! A finding needs all of: a database method, text shaped like a statement,
//! and a value in it that traces back to an argument. Bound parameters, tagged
//! templates, constants, typed numbers, escaping helpers and generated
//! placeholder lists are all left alone.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::detect::Hit;
use crate::lex::Lang;
use crate::scope::Facts;
use crate::source::Source;

macro_rules! re {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new($pattern).expect("static regex"));
    };
}

re!(
    SINK,
    r"\.(?:query|execute|executemany|executescript|exec|all|get|run|raw|unsafe|prepare|fetch|fetchrow|fetchval|\$?queryRawUnsafe|\$?executeRawUnsafe)\s*(?:<[^()\n]{0,200}>\s*)?\("
);
// A statement opening a string. `SELECT` needs a column list before `FROM`, so
// that "Select a file from " is prose.
re!(
    STATEMENT,
    concat!(
        r#"(?is)["'`]\s*(?:--[^\n]*\n\s*)?(?:"#,
        r#"SELECT\s+(?:DISTINCT\s+)?(?:\*|\$?\{[^}]*\}|[\w."]+(?:\([^)]*\))?)(?:\s+AS\s+\w+)?"#,
        r#"(?:\s*,\s*(?:\*|\$?\{[^}]*\}|[\w."]+(?:\([^)]*\))?)(?:\s+AS\s+\w+)?)*\s+FROM\b"#,
        r#"|SELECT\s+["'`]\s*\+[\s\S]{0,300}?\bFROM\b"#,
        r#"|INSERT\s+INTO\s|DELETE\s+FROM\s|UPDATE\s+\S{1,80}\s+SET\s"#,
        r#"|WITH\s+(?:RECURSIVE\s+)?[\w"]+\s+AS\s*\("#,
        r#"|(?:DROP|CREATE|ALTER|TRUNCATE)\s+TABLE\s)"#,
    )
);
// `name = `, `name: string = ` and `name += `.
re!(
    ASSIGN,
    r"\b([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*[\w$.\[\]|]+[ \t]*)?(\+?)="
);
re!(DESTRUCTURE, r"\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*");
// Escaping, or turning the value into something that cannot carry SQL.
re!(
    SANITIZER,
    r"\b(?:Number|parseInt|parseFloat|BigInt|Boolean|int|float|bool|len|escape\w*|quote\w*|sanitize\w*|Identifier|Literal|mogrify|format)\s*\("
);
// `?, ?, ?` built to match the number of values bound.
re!(
    PLACEHOLDERS,
    r#"\.map\(\s*(?:\([^()]*\)|\w+)\s*=>\s*(?:["']\?["']|`\$\$\{|["'`]\$["'`]\s*\+)|["'](?:\?|%s)["']\s*\]?\s*(?:\*|for\s)|\.fill\(\s*["']\?"#
);
re!(PY_CHOICE, r"\bif\b[^\n{}+,]*?\belse\b");

// Every look back or ahead is capped, and so is the tracing in one file, so
// that a hostile file cannot turn any of it quadratic.
const MAX_DEPTH: usize = 4;
const MAX_NAMES: usize = 64;
const MAX_STATEMENT: usize = 4000;
const MAX_CONDITION: usize = 300;
const MAX_TRACES: usize = 20_000;

/// Where an expression starting at `start` ends.
fn expression_end(s: &Source, start: usize) -> usize {
    let limit = s.around(start, 0, MAX_STATEMENT).end;
    let code = s.code.as_bytes();
    let mut quote = None;
    let mut i = start;
    while i < limit {
        let byte = code[i];
        if let Some(open) = quote {
            // Interpolations are code, and may hold quotes of their own.
            if byte == b'{' {
                i = s.closing(i);
            } else if byte == open {
                quote = None;
            }
        } else {
            match byte {
                b'"' | b'\'' | b'`' => quote = Some(byte),
                b'(' | b'[' | b'{' => i = s.closing(i),
                b';' | b')' | b']' | b'}' => return i,
                b'\n' => {
                    let before = s.code[start..i].trim_end();
                    let after = s.code[i..limit].trim_start();
                    let goes_on = before.is_empty()
                        || before.ends_with(['+', '=', ',', '.', '?', ':'])
                        || after.starts_with(['+', '.', '?', ':', '%']);
                    if !goes_on {
                        return i;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    limit
}

struct Sql<'f, 'a, 's> {
    s: &'a Source<'s>,
    facts: &'f Facts<'a, 's>,
    /// Where each statement-shaped string opens, tagged templates aside.
    statements: Vec<usize>,
    /// Name to each `(offset, appends, start of value)`.
    assigned: HashMap<&'a str, Vec<(usize, bool, usize)>>,
    /// `(offset, names, start of value)` of each `const { .. } =`.
    destructured: Vec<(usize, Range<usize>, usize)>,
    /// How many more expressions may be traced.
    traces: usize,
}

impl<'a, 's> Sql<'_, 'a, 's> {
    fn value(&self, start: usize) -> Range<usize> {
        start..expression_end(self.s, start)
    }

    fn capped(&self, range: Range<usize>) -> Range<usize> {
        let end = self.s.around(range.start, 0, MAX_STATEMENT).end;
        range.start..range.end.min(end)
    }

    /// The values `name` holds at `offset`: its last assignment and whatever
    /// was appended since.
    fn values(&self, name: &str, offset: usize) -> Vec<Range<usize>> {
        let Some(history) = self.assigned.get(name) else {
            return Vec::new();
        };
        let before = history.partition_point(|a| a.0 < offset);
        let mut found = Vec::new();
        for (_, appends, start) in history[..before].iter().rev().take(16) {
            found.push(self.value(*start));
            if !appends {
                break;
            }
        }
        found
    }

    /// The text behind an argument: itself, or what a lone variable holds.
    fn pieces(&self, argument: Range<usize>, sink: usize) -> Vec<Range<usize>> {
        let argument = self.capped(argument);
        let text = self.s.code[argument.clone()].trim();
        let lone = !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == '$');
        let values = match lone {
            true => self.values(text, sink),
            false => Vec::new(),
        };
        match values.is_empty() {
            true => vec![argument],
            false => values,
        }
    }

    /// A tagged template hands its values to the tag, which binds them.
    fn tagged(&self, quote: usize) -> bool {
        if self.s.lang != Lang::Js || self.s.nc.as_bytes()[quote] != b'`' {
            return false;
        }
        let near = self.s.around(quote, 200, 0);
        let before = self.s.code[near.start..quote].trim_end();
        let word = before
            .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .next()
            .unwrap_or("");
        before.ends_with('>') && !before.ends_with("=>")
            || !["", "return", "await", "yield", "case", "else"].contains(&word)
    }

    fn is_statement(&self, piece: &Range<usize>) -> bool {
        let from = self.statements.partition_point(|&at| at < piece.start);
        self.statements.get(from).is_some_and(|&at| at < piece.end)
    }

    /// The innermost bracket pair around `at` within `range`, else all of it.
    fn enclosing(&self, range: &Range<usize>, at: usize) -> Range<usize> {
        let code = self.s.code.as_bytes();
        let mut depth = 0usize;
        for i in (range.start..at).rev() {
            match code[i] {
                b')' | b']' | b'}' => depth += 1,
                b'(' | b'[' | b'{' if depth == 0 => return i..self.s.closing(i),
                b'(' | b'[' | b'{' => depth -= 1,
                _ => {}
            }
        }
        range.clone()
    }

    /// Parts of an expression whose names never reach the text as written.
    fn harmless(&self, range: &Range<usize>) -> Vec<Range<usize>> {
        let code = &self.s.code[range.clone()];
        let mut out = Vec::new();
        for m in SANITIZER.find_iter(code) {
            // `"..{}".format(x)` is the injection, `format("%L", x)` the cure.
            let method = m.as_str().starts_with("format")
                && self.s.byte_before(range.start + m.start()) == b'.';
            if !method {
                let open = range.start + m.end() - 1;
                out.push(open..self.s.closing(open));
            }
        }
        for m in PLACEHOLDERS.find_iter(&self.s.nc[range.clone()]) {
            out.push(self.enclosing(range, range.start + m.start()));
        }
        // A condition picks between values; it is not one.
        if self.s.lang == Lang::Python {
            for m in PY_CHOICE.find_iter(code) {
                out.push(range.start + m.start()..range.start + m.end());
            }
        } else {
            let bytes = code.as_bytes();
            for (at, _) in code.match_indices('?') {
                if matches!(bytes.get(at + 1), Some(b'.' | b'?'))
                    || at.checked_sub(1).is_some_and(|i| bytes[i] == b'?')
                {
                    continue;
                }
                let mut depth = 0usize;
                let mut from = 0;
                for i in (at.saturating_sub(MAX_CONDITION)..at).rev() {
                    match bytes[i] {
                        b')' | b']' | b'}' => depth += 1,
                        b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
                        b'(' | b'[' | b'{' => from = i + 1,
                        b'+' | b',' | b':' if depth == 0 => from = i + 1,
                        _ => {}
                    }
                    if from != 0 {
                        break;
                    }
                }
                out.push(range.start + from..range.start + at);
            }
        }
        out
    }

    /// Whether a value in `range` traces back to an argument.
    fn traces_to_argument(&mut self, range: Range<usize>, sink: usize, depth: usize) -> bool {
        if depth > MAX_DEPTH || self.traces == 0 {
            return false;
        }
        self.traces -= 1;
        let harmless = self.harmless(&range);
        let s = self.s;
        for (at, name) in s.identifiers(range).take(MAX_NAMES) {
            if harmless.iter().any(|h| h.contains(&at)) {
                continue;
            }
            let before = &self.s.code[..at];
            let property = before.ends_with('.') && !before.ends_with("...");
            let called = self.s.code[at + name.len()..].trim_start().starts_with('(');
            let constant = !name.bytes().any(|b| b.is_ascii_lowercase());
            if property || called || constant {
                continue;
            }
            match self.facts.argument(sink, name) {
                Some(true) => return true,
                Some(false) => continue,
                None => {}
            }
            let mut sources = self.values(name, sink);
            if sources.is_empty() {
                let before = self.destructured.partition_point(|d| d.0 < sink);
                sources.extend(
                    self.destructured[..before]
                        .iter()
                        .rev()
                        .take(32)
                        .find(|(_, names, _)| {
                            s.identifiers(names.clone())
                                .take(32)
                                .any(|(_, n)| n == name)
                        })
                        .map(|(_, _, start)| self.value(*start)),
                );
            }
            // A value may not be traced through itself.
            if sources
                .into_iter()
                .filter(|value| !value.contains(&at))
                .any(|value| self.traces_to_argument(value, sink, depth + 1))
            {
                return true;
            }
        }
        false
    }
}

pub fn injection<'a, 's>(s: &'a Source<'s>, facts: &Facts<'a, 's>, hits: &mut Vec<Hit>) {
    if !matches!(s.lang, Lang::Js | Lang::Python) {
        return;
    }
    let sinks: Vec<usize> = SINK.find_iter(&s.code).map(|m| m.start()).collect();
    if sinks.is_empty() {
        return;
    }
    let mut sql = Sql {
        s,
        facts,
        statements: Vec::new(),
        assigned: HashMap::new(),
        destructured: Vec::new(),
        traces: MAX_TRACES,
    };
    sql.statements = STATEMENT
        .find_iter(&s.nc)
        .map(|m| m.start())
        .filter(|&quote| !sql.tagged(quote))
        .collect();
    if sql.statements.is_empty() {
        return;
    }
    for c in ASSIGN.captures_iter(&s.code) {
        let (Some(whole), Some(name), Some(plus)) = (c.get(0), c.get(1), c.get(2)) else {
            continue;
        };
        // `==` and `=>` assign nothing.
        if matches!(s.code.as_bytes().get(whole.end()), Some(b'=' | b'>')) {
            continue;
        }
        sql.assigned.entry(name.as_str()).or_default().push((
            name.start(),
            !plus.is_empty(),
            whole.end(),
        ));
    }
    for c in DESTRUCTURE.captures_iter(&s.code) {
        if let (Some(whole), Some(names)) = (c.get(0), c.get(1)) {
            sql.destructured
                .push((whole.start(), names.range(), whole.end()));
        }
    }
    for sink in sinks {
        let Some(first) = s.args(sink).and_then(|a| s.leading_args(&a)[0].clone()) else {
            continue;
        };
        let pieces = sql.pieces(first, sink);
        if pieces.iter().any(|p| sql.is_statement(p))
            && pieces
                .into_iter()
                .any(|p| sql.traces_to_argument(p, sink, 0))
        {
            hits.push(Hit::new("TENON-EXEC-05", sink));
        }
    }
}
