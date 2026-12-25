//! Function boundaries, what a suppression may look at, and where a value came
//! from. A check only excuses the call it sits next to, and only code counts:
//! never a string or a comment.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::lex::Lang;
use crate::source::Source;

macro_rules! re {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new($pattern).expect("static regex"));
    };
}

re!(
    CONTAINMENT,
    r"\.startsWith\(\s*[A-Za-z_]|\.startswith\(\s*[A-Za-z_]|\.starts_with\(|\bis_relative_to\(|\brelative\(|\brealpath|\bcommonpath\(|\bstrings\.HasPrefix\("
);
// The name has to say it checks a path: `safeParse` or `checkQuota` do not.
re!(
    VALIDATOR,
    r"(?i)\b(?:\w*(?:validate|assert|ensure|verify|check|safe|secure)\w*(?:path|file|dir|root|inside|within|join|resolve)\w*|\w*(?:path|file|dir)\w*(?:safe|allowed|valid|inside|within)\w*|sanitize\w*|(?:is_?)?(?:inside|within)\w*)\s*\("
);
re!(
    AUTH_EVIDENCE,
    r"(?i)authorization|bearer|verify_?token|authenticat|auth_?provider|\bauth\s*=|(?:headers|\breq\.|\brequest\.)[^\n]{0,60}api[_\-]?key|(?:verify|require|check)_?api_?key|oauth|\bjwt\b|x-api-key|\bmtls\b|signature"
);
// Reading or setting a credential header is code even though the name of the
// header is a string. The match must begin in code.
re!(
    AUTH_HEADER,
    r#"(?i)headers(?:\.get)?\s*[\[(]\s*["'](?:authorization|x-api-key)["']|["'](?:authorization|x-api-key)["']\s*:"#
);
// Go hands back the file and an error; the first name is the file.
re!(
    GO_TEMPORARY,
    r"\b([A-Za-z_]\w*)[ \t]*,[ \t]*\w+[ \t]*:?=[ \t]*(os\.(?:CreateTemp|MkdirTemp)\([^\n]*)"
);
re!(
    ASSIGNMENT,
    r"(?m)\b([A-Za-z_$][\w$]*)[ \t]*(?::=|=)([^=>\n;][^\n;]*)"
);
// An input the schema limits to numbers, flags or a fixed set.
re!(
    FIXED_BY_SCHEMA,
    r"\b([A-Za-z_$][\w$]*)\s*:\s*z\s*\.\s*(?:coerce\s*\.\s*)?(?:number|boolean|bigint|enum|nativeEnum|literal)\b"
);
re!(
    HANDLER_CALL,
    r"\.(?:tool|registerTool|addTool|setRequestHandler|resource|registerResource|prompt|registerPrompt)\s*\("
);
re!(PY_HANDLER, r"@\w+\.(?:tool|resource|prompt|call_tool)\b");
re!(PY_DEF, r"^(?:async[ \t]+)?def[ \t]");
re!(
    FUNCTION_KEYWORD,
    r"\b(?:func|fn)\b[^\n]*$|\bfunction\b[^{};]*$"
);

/// One quoted string with nothing put into it.
fn whole_string(text: &str) -> bool {
    let mut chars = text.trim().chars();
    match (chars.next(), chars.next_back()) {
        (Some(open @ ('"' | '\'' | '`')), Some(close)) if open == close => {
            let inner = chars.as_str();
            !inner.contains(open) && !inner.contains("${")
        }
        _ => false,
    }
}

/// Whether the name at `start` is read off the global `object`, as in
/// `process.env`.
pub fn member_of(code: &str, start: usize, object: &str) -> bool {
    code[..start]
        .strip_suffix(object)
        .is_some_and(|head| !head.ends_with(|c: char| c.is_alphanumeric() || "_$.".contains(c)))
}

/// `name = value` or `name: Type = value` in a parameter list.
fn has_default(params: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    params.match_indices(name).any(|(at, _)| {
        let rest = &params[at + name.len()..];
        !params[..at].ends_with(word)
            && !rest.starts_with(word)
            && rest
                .split(',')
                .next()
                .is_some_and(|one| one.replace("=>", "").contains('='))
    })
}

struct Block {
    start: usize,
    /// The `{` of a braced function, or where a Python one begins.
    open: usize,
    end: usize,
    parent: Option<usize>,
    function: bool,
}

#[derive(Default)]
struct Scopes {
    blocks: Vec<Block>,
    /// From this offset on, the innermost block is this one.
    events: Vec<(usize, Option<usize>)>,
}

/// Whether `tail` can be a return type. In `name(): T { try` the block has
/// already opened, and what follows is inside it.
fn is_return_type(tail: &str) -> bool {
    let mut depth = 0usize;
    for byte in tail.bytes() {
        match byte {
            b'{' => depth += 1,
            b'}' if depth == 0 => return false,
            b'}' => depth -= 1,
            b';' if depth == 0 => return false,
            _ => {}
        }
    }
    depth == 0
}

/// Whether the text before a `{` opens a function.
fn opens_function(s: &Source, open: usize) -> bool {
    let near = s.around(open, 300, 0);
    let header = &s.code[near.start..open];
    let trimmed = header.trim_end();
    if trimmed.ends_with("=>") || FUNCTION_KEYWORD.is_match(trimmed) {
        return true;
    }
    // A method: `name(..) {` or `name(..): Type {`.
    let Some(close) = trimmed.rfind(')') else {
        return false;
    };
    let tail = trimmed[close + 1..].trim_start();
    if !(tail.is_empty() || tail.starts_with(':') && is_return_type(tail)) {
        return false;
    }
    let mut depth = 0usize;
    for (i, byte) in trimmed[..=close].bytes().enumerate().rev() {
        match byte {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    let before = trimmed[..i].trim_end();
                    let word = before
                        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .next()
                        .unwrap_or("");
                    return !["", "if", "for", "while", "switch", "catch", "with"].contains(&word);
                }
            }
            _ => {}
        }
    }
    false
}

fn brace_scopes(s: &Source) -> Scopes {
    let mut scopes = Scopes::default();
    let mut current: Option<usize> = None;
    for (i, &byte) in s.code.as_bytes().iter().enumerate() {
        if byte == b'{' {
            let end = s.closing(i);
            let function = opens_function(s, i);
            // The header, so that parameters belong to their function.
            let near = s.around(i, 300, 0);
            let start = s.code[near.start..i]
                .rfind([';', '{', '}'])
                .map_or(near.start, |at| near.start + at + 1);
            scopes.blocks.push(Block {
                start,
                open: i,
                end,
                parent: current,
                function,
            });
            current = Some(scopes.blocks.len() - 1);
            scopes.events.push((i + 1, current));
        } else if byte == b'}'
            && let Some(block) = current
            && scopes.blocks[block].end == i
        {
            current = scopes.blocks[block].parent;
            scopes.events.push((i + 1, current));
        }
    }
    scopes
}

/// Python functions, by indentation. Lines inside brackets do not count.
fn python_scopes(s: &Source) -> Scopes {
    let mut scopes = Scopes::default();
    let mut open: Vec<(usize, usize)> = Vec::new();
    let mut depth = 0i64;
    let mut offset = 0;
    let mut decorators: Option<usize> = None;
    for line in s.code.split_inclusive('\n') {
        let text = line.trim_start();
        let indent = line.len() - text.len();
        if depth <= 0 && !text.is_empty() {
            while let Some(&(at, block)) = open.last() {
                if indent > at {
                    break;
                }
                scopes.blocks[block].end = offset;
                open.pop();
                scopes.events.push((offset, open.last().map(|o| o.1)));
            }
            if text.starts_with('@') {
                decorators.get_or_insert(offset);
            } else {
                if PY_DEF.is_match(text) {
                    scopes.blocks.push(Block {
                        start: decorators.unwrap_or(offset),
                        open: offset,
                        end: s.code.len(),
                        parent: open.last().map(|o| o.1),
                        function: true,
                    });
                    let block = scopes.blocks.len() - 1;
                    open.push((indent, block));
                    scopes
                        .events
                        .push((decorators.unwrap_or(offset), Some(block)));
                }
                decorators = None;
            }
        }
        for byte in line.bytes() {
            match byte {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                _ => {}
            }
        }
        offset += line.len();
    }
    scopes
}

/// How far apart things may be and still vouch for each other.
const NEAR_LINES: usize = 30;
const MAX_DEPTH: usize = 32;
const MAX_NAMES: usize = 256;

fn any_within(sorted: &[usize], range: &Range<usize>) -> bool {
    let from = sorted.partition_point(|&at| at < range.start);
    sorted.get(from).is_some_and(|&at| at < range.end)
}

/// Where a value was chosen, when that was not by the caller.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Fixed by the author: literals, `__dirname`, `__file__`.
    Author,
    /// The command line of the person who started the program.
    Argv,
    /// Passed through a validating function.
    Validated,
}

pub struct Facts<'a, 's> {
    s: &'a Source<'s>,
    scopes: Scopes,
    containment: Vec<usize>,
    /// Name handed to a validating function, and where.
    validated: HashMap<&'a str, Vec<usize>>,
    validators: Vec<usize>,
    auth: Vec<usize>,
    /// Name to each `(offset, value)` assigned to it.
    assigned: HashMap<&'a str, Vec<(usize, Range<usize>)>>,
    handlers: Vec<Range<usize>>,
    /// Names a schema limits to values that cannot carry text.
    fixed: HashSet<&'a str>,
    lines: Vec<usize>,
}

impl<'a, 's> Facts<'a, 's> {
    pub fn new(s: &'a Source<'s>) -> Self {
        let scopes = match s.lang {
            Lang::Python => python_scopes(s),
            Lang::Js | Lang::Go | Lang::Rust => brace_scopes(s),
        };
        let containment = CONTAINMENT.find_iter(&s.code).map(|m| m.start()).collect();

        let mut validated: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut validators = Vec::new();
        for m in VALIDATOR.find_iter(&s.code) {
            // Declaring a validator is not calling it.
            if s.ends_with_before(m.start(), "function") || s.ends_with_before(m.start(), "def") {
                continue;
            }
            validators.push(m.start());
            let Some(args) = s.args(m.start()) else {
                continue;
            };
            for (_, name) in s.identifiers(args).take(8) {
                validated.entry(name).or_default().push(m.start());
            }
        }

        let header = AUTH_HEADER
            .find_iter(&s.nc)
            .filter(|m| s.in_code(m.start()))
            .map(|m| m.start());
        let mut auth: Vec<usize> = AUTH_EVIDENCE
            .find_iter(&s.code)
            .map(|m| m.start())
            .filter(|&at| {
                // Importing a helper is not using it.
                let near = s.around(at, 200, 0);
                let line = s.code[near.start..at]
                    .rfind('\n')
                    .map_or(near.start, |i| near.start + i + 1);
                let line = s.code[line..].trim_start();
                !(line.starts_with("import ") || line.starts_with("from "))
            })
            .chain(header)
            .collect();
        auth.sort_unstable();

        let mut assigned: HashMap<&str, Vec<(usize, Range<usize>)>> = HashMap::new();
        for c in ASSIGNMENT.captures_iter(&s.code) {
            if let (Some(name), Some(value)) = (c.get(1), c.get(2)) {
                let end = value.start() + s.around(value.start(), 0, 300).len();
                assigned
                    .entry(name.as_str())
                    .or_default()
                    .push((name.start(), value.start()..value.end().min(end)));
            }
        }

        if s.lang == Lang::Go {
            for c in GO_TEMPORARY.captures_iter(&s.code) {
                if let (Some(name), Some(value)) = (c.get(1), c.get(2)) {
                    let history = assigned.entry(name.as_str()).or_default();
                    history.push((name.start(), value.range()));
                    history.sort_by_key(|(at, _)| *at);
                }
            }
        }

        let mut handlers: Vec<Range<usize>> = HANDLER_CALL
            .find_iter(&s.code)
            .filter_map(|m| s.args(m.start()))
            .collect();
        if s.lang == Lang::Python {
            handlers.extend(scopes.blocks.iter().filter_map(|b| {
                let head = s.around(b.start, 0, 300);
                PY_HANDLER.is_match(&s.code[head]).then_some(b.start..b.end)
            }));
        }

        let fixed = FIXED_BY_SCHEMA
            .captures_iter(&s.code)
            .filter_map(|c| c.get(1))
            .map(|m| m.as_str())
            .collect();

        let mut lines = vec![0];
        lines.extend(s.code.match_indices('\n').map(|(i, _)| i + 1));
        Self {
            s,
            scopes,
            containment,
            validated,
            validators,
            auth,
            assigned,
            handlers,
            fixed,
            lines,
        }
    }

    fn innermost(&self, offset: usize) -> Option<usize> {
        let at = self.scopes.events.partition_point(|e| e.0 <= offset);
        at.checked_sub(1).and_then(|i| self.scopes.events[i].1)
    }

    /// The function around `offset`, if it is inside one.
    fn function(&self, offset: usize) -> Option<&Block> {
        let mut block = self.innermost(offset);
        for _ in 0..MAX_DEPTH {
            let found = &self.scopes.blocks[block?];
            if found.function {
                return Some(found);
            }
            block = found.parent;
        }
        None
    }

    fn lines_around(&self, offset: usize, count: usize) -> Range<usize> {
        let line = self.lines.partition_point(|&at| at <= offset) - 1;
        let start = self.lines[line.saturating_sub(count)];
        let end = self
            .lines
            .get(line + count + 1)
            .copied()
            .unwrap_or(self.s.code.len());
        start..end
    }

    /// What a path check must sit in to excuse a call at `offset`: its
    /// function, or a few lines of top-level code.
    fn window(&self, offset: usize) -> Range<usize> {
        self.function(offset)
            .map_or_else(|| self.lines_around(offset, 10), |f| f.start..f.end)
    }

    /// Whether the call at `offset` sits next to a containment check, or one of
    /// `names` went through a validator there.
    pub fn contained(&self, offset: usize, names: &HashSet<&str>) -> bool {
        // Without a working lexer a comment looks like code, so nothing may
        // excuse anything.
        if self.s.raw {
            return false;
        }
        let window = self.window(offset);
        any_within(&self.containment, &window)
            || names.iter().any(|name| {
                self.validated
                    .get(name)
                    .is_some_and(|at| any_within(at, &window))
            })
    }

    /// Whether a credential check is visible near `offset`.
    pub fn authenticated(&self, offset: usize) -> bool {
        if self.s.raw {
            return false;
        }
        let near = self.lines_around(offset, NEAR_LINES);
        any_within(&self.auth, &near)
            || self
                .function(offset)
                .is_some_and(|f| any_within(&self.auth, &(f.start..f.end)))
    }

    /// Whether `name` holds nothing but strings written out in full.
    pub fn literal(&self, offset: usize, name: &str) -> bool {
        !self.s.raw
            && self.argument(offset, name).is_none()
            && self.assigned.get(name).is_some_and(|history| {
                history
                    .iter()
                    .all(|(_, value)| whole_string(&self.s.nc[value.clone()]))
            })
    }

    /// Whether `name` is only ever a constant holding the program's own
    /// process number.
    pub fn process_number(&self, offset: usize, name: &str) -> bool {
        !self.s.raw
            && self.argument(offset, name).is_none()
            && self.assigned.get(name).is_some_and(|history| {
                history.iter().all(|(at, value)| {
                    self.s.ends_with_before(*at, "const")
                        && matches!(
                            self.s.code[value.clone()].trim(),
                            "process.pid" | "process.ppid"
                        )
                })
            })
    }

    /// Whether the file registers anything a caller can invoke.
    pub fn has_handlers(&self) -> bool {
        !self.handlers.is_empty()
    }

    pub fn in_handler(&self, offset: usize) -> bool {
        self.handlers.iter().any(|h| h.contains(&offset))
    }

    /// Whether `name` is a parameter of a function around `offset`.
    fn is_parameter(&self, offset: usize, name: &str) -> bool {
        let mut block = self.innermost(offset);
        for _ in 0..MAX_DEPTH {
            let Some(found) = block.map(|b| &self.scopes.blocks[b]) else {
                return false;
            };
            if found.function {
                // The list before the brace, however many lines it spans. One
                // with a default holds the author's choice until overridden.
                if self.s.lang != Lang::Python {
                    let params = self.parameters_before(found.open);
                    if self.declared(params, name).is_some() && !has_default(params, name) {
                        return true;
                    }
                }
                let head = self.s.around(found.start, 0, 300);
                let text = &self.s.code[head];
                let params = text.find('(').map_or("", |open| {
                    let rest = &text[open..];
                    &rest[..rest.find(['{', '\n']).unwrap_or(rest.len())]
                });
                if params
                    .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
                    .any(|p| p == name)
                {
                    return true;
                }
            }
            block = found.parent;
        }
        false
    }

    /// The text of the parameter list ending just before `end`, in a braced
    /// language: `(a, { b }): T =>` or `a =>`.
    fn parameters_before(&self, end: usize) -> &str {
        let near = self.s.around(end, 400, 0);
        let header = self.s.code[near.start..end].trim_end();
        let header = header.strip_suffix("=>").unwrap_or(header).trim_end();
        if let Some(close) = header.rfind(')') {
            let tail = header[close + 1..].trim_start();
            if tail.is_empty() || tail.starts_with(':') {
                let mut depth = 0usize;
                for (i, byte) in header[..=close].bytes().enumerate().rev() {
                    match byte {
                        b')' => depth += 1,
                        b'(' => {
                            depth -= 1;
                            if depth == 0 {
                                return &header[i..=close];
                            }
                        }
                        _ => {}
                    }
                }
                return "";
            }
        }
        header
            .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .next()
            .unwrap_or("")
    }

    /// Whether `params` declares `name`, and if so whether it can carry text:
    /// a number, a flag or one of a fixed set cannot.
    fn declared(&self, params: &str, name: &str) -> Option<bool> {
        let word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
        params.split(|c| !word(c)).any(|p| p == name).then(|| {
            let typed = params.match_indices(name).any(|(at, _)| {
                let rest = params[at + name.len()..].trim_start();
                let rest = rest.strip_prefix('?').unwrap_or(rest).trim_start();
                rest.strip_prefix(':').is_some_and(|kind| {
                    let kind = kind.trim_start();
                    let kind = &kind[..kind.find(|c| !word(c)).unwrap_or(kind.len())];
                    [
                        "number", "boolean", "bigint", "int", "float", "bool", "Literal",
                    ]
                    .contains(&kind)
                })
            });
            !typed && !self.fixed.contains(name)
        })
    }

    /// Whether `name`, used at `offset`, is a parameter of a function around
    /// it. `Some(false)` is a parameter that cannot carry text.
    pub fn argument(&self, offset: usize, name: &str) -> Option<bool> {
        let mut block = self.innermost(offset);
        for _ in 0..MAX_DEPTH {
            let Some(found) = block.map(|b| &self.scopes.blocks[b]) else {
                break;
            };
            if found.function {
                let params = if self.s.lang == Lang::Python {
                    let head = self.s.around(found.open, 0, 600);
                    self.s.code[head.clone()]
                        .find("def ")
                        .and_then(|at| self.s.args(head.start + at))
                        .map_or("", |args| {
                            let end = self.s.around(args.start, 0, 600).end;
                            &self.s.code[args.start..args.end.min(end)]
                        })
                } else {
                    self.parameters_before(found.open)
                };
                if let Some(text) = self.declared(params, name) {
                    return Some(text);
                }
            }
            block = found.parent;
        }
        if self.s.lang == Lang::Python {
            return None;
        }
        // An arrow function without braces, earlier in the same statement.
        let near = self.s.around(offset, 400, 0);
        let statement = &self.s.code[near.start..offset];
        let from = statement.rfind(';').map_or(0, |i| i + 1);
        statement[from..].match_indices("=>").find_map(|(at, _)| {
            let params = self.parameters_before(near.start + from + at + 2);
            self.declared(params, name)
        })
    }

    /// Where the value of `name`, used at `offset`, was chosen. `None` means it
    /// may have come from the caller.
    pub fn origin(&self, name: &str, offset: usize, depth: usize) -> Option<Origin> {
        if self.s.raw || depth > 4 || self.is_parameter(offset, name) {
            return None;
        }
        let history = self.assigned.get(name)?;
        let at = history.partition_point(|a| a.0 < offset).checked_sub(1)?;
        let (assigned_at, value) = history[at].clone();
        self.value_origin(value, assigned_at, depth)
    }

    fn value_origin(&self, value: Range<usize>, at: usize, depth: usize) -> Option<Origin> {
        let code = &self.s.code;
        if any_within(&self.validators, &value) {
            return Some(Origin::Validated);
        }
        let text = &code[value.clone()];
        // The system picked the name, and the program made the file.
        let made = text.trim_start();
        if self.s.lang == Lang::Go
            && (made.starts_with("os.CreateTemp(") || made.starts_with("os.MkdirTemp("))
        {
            return Some(Origin::Author);
        }
        let argv = text.contains("process.argv") || text.contains("sys.argv");
        let meta = text.contains("import.meta");
        let mut origin = if argv { Origin::Argv } else { Origin::Author };
        for (start, name) in self.s.identifiers(value).take(MAX_NAMES) {
            let next = code[start + name.len()..].trim_start().bytes().next();
            let fixed = !name.bytes().any(|b| b.is_ascii_lowercase())
                || name.starts_with("__")
                || next == Some(b'(')
                || (matches!(name, "path" | "os" | "process" | "sys") && next == Some(b'.'))
                || (argv && name == "argv")
                || (meta && matches!(name, "import" | "meta" | "url"));
            // The running program's own number, not something it was told.
            let own_id = matches!(name, "pid" | "ppid") && member_of(code, start, "process.");
            // Set by whoever runs the program, not by whoever calls the tool.
            let environment = (name == "env" && member_of(code, start, "process."))
                || member_of(code, start, "process.env.")
                || (name == "environ" && member_of(code, start, "os."));
            if fixed || own_id || environment {
                continue;
            }
            match self.origin(name, at, depth + 1)? {
                Origin::Author => {}
                other => origin = other,
            }
        }
        Some(origin)
    }
}
