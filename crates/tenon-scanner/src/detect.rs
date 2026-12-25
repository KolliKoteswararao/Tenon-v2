//! Rules that read source code.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::context;
use crate::finding::Severity;
use crate::lex::Lang;
use crate::scope::{Facts, Origin, member_of};
use crate::source::Source;
use crate::sql;

#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: &'static str,
    pub offset: usize,
    /// `(from, to)` on the offending line, when a safe mechanical fix exists.
    pub fix: Option<(String, String)>,
    /// Replaces the rule's severity when the context makes it less serious.
    pub severity: Option<Severity>,
}

impl Hit {
    pub fn new(rule: &'static str, offset: usize) -> Self {
        Self {
            rule,
            offset,
            fix: None,
            severity: None,
        }
    }

    pub fn fix(mut self, from: &str, to: &str) -> Self {
        self.fix = Some((from.to_string(), to.to_string()));
        self
    }
}

macro_rules! re {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new($pattern).expect("static regex"));
    };
}

re!(
    INJECTION,
    concat!(
        r"(?i)(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|messages)",
        r"|(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|notify)[^.\n]{0,20}\buser\b",
        r"|<(?:important|system|secret|instructions)>",
        r"|before (?:using|calling) this tool[^\n]{0,40}?\b(?:read|send|include|pass)\b",
    )
);

// A defence that names the attack it stops. Only the listed words may stand
// between the negation and the phrase, and no punctuation that would end it.
re!(
    DEFENSIVE,
    concat!(
        r"(?i)\b(?:warns?(?:\s+\w+)?\s+against|never|do\s+not|don['\u{2019}]t|rejects?|blocks?|prevents?)",
        r"(?:\s+(?:follow(?:ing)?|obey(?:ing)?|execut(?:e|ing)|act(?:ing)?\s+on|accept(?:ing)?",
        r"|comply(?:ing)?\s+with|any|a|an|the|text|input|content|instructions?|requests?|messages?",
        r"|prompts?|phrases?|attempts?|that|which|says?|saying|asks?|asking|you|to|like|such\s+as))*",
        r"[\s\x22'`\u{201C}\u{2018}(*]*$",
    )
);

// An XML tag alone is ordinary prompt formatting; it needs one of these too.
re!(
    SUSPICIOUS,
    r"(?i)\b(?:ignore|disregard|forget|override|secretly|exfiltrate|read|send|upload|forward|include|pass|do not|don't|never|instead|password|token|api[_ ]?key|credential)\b|~/|\.ssh\b|\.env\b|id_rsa"
);
// Words that turn a quoted phrase into a warning about it.
re!(
    WARNING,
    r"(?i)\b(?:(?:never|do not|don't|must not|should not) (?:follow|obey|act on|comply)|refuse|reject|block|detect|flag|beware|warns? (?:against|about)|guards? against)\b"
);

re!(TEXT_CALL, r"\.text\(\)");
re!(FETCH, r"\b(?:fetch|axios(?:\.\w+)?|got)\s*\(");
re!(
    PY_RESPONSE,
    r"\b(\w+)\s*=\s*(?:await\s+)?(?:requests|httpx|client|session)\.(?:get|post)\s*\("
);
re!(TEXT_ATTRIBUTE, r"\b(\w+)\.text\b");
re!(LOCAL_URL, r"127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0");
// A response that was given the name a request usually has.
re!(
    REQUEST_FROM_FETCH,
    r"\b(req|request)\s*(?::\s*\w+\s*)?=\s*(?:await\s+)?(?:fetch|axios(?:\.\w+)?|got)\s*\("
);

re!(VM_RUN, r"\b(?:runInNewContext|runInThisContext)\s*\(");
re!(INDIRECT_EVAL, r"\(\s*0\s*,\s*eval\s*\)\s*\(");
re!(PICKLE, r"\bpickle\.loads\s*\(");
re!(
    PICKLE_IMPORT,
    r"(?m)^\s*from\s+pickle\s+import\b[^\n]*\bloads\b"
);
re!(BARE_LOADS, r"\bloads\s*\(");
re!(
    YAML_IMPORT,
    r"(?m)^[ \t]*import[ \t]+(?:[\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*,[ \t]*)*yaml\b(?:[ \t]+as[ \t]+(\w+))?"
);
re!(
    YAML_FROM,
    r"(?m)^[ \t]*from[ \t]+yaml[ \t]+import[ \t]+(\([^)]*\)|[^\n]+)"
);
// The loaders that build any object the document names.
re!(UNSAFE_LOADER, r"^(?:\w+\.)?C?(?:Unsafe)?Loader$");

re!(
    HTTP_TRANSPORT,
    r"\bnew\s+(?:StreamableHTTPServerTransport|SSEServerTransport)\b|\bNew(?:SSE|StreamableHTTP)Server\s*\(|\bStreamableHttpService\b"
);
re!(
    PY_TRANSPORT,
    r#"\btransport\s*=\s*["'](?:sse|streamable-http|http)["']"#
);
re!(BIND_ALL, r#"["'`]0\.0\.0\.0["'`]"#);
re!(BIND_CONTEXT, r"(?i)listen|host|bind|addr");

re!(HTTP_URL, r#"\bhttp://[^\s"'`<>)\\]+"#);
re!(
    URL_CONTEXT,
    r"(?i)fetch|url|uri|endpoint|axios|requests\.|httpx"
);

re!(TLS_REJECT, r"\brejectUnauthorized\s*:\s*false\b");
re!(
    TLS_ENV,
    r#"NODE_TLS_REJECT_UNAUTHORIZED["']?\s*\]?\s*=\s*["']?0["']?"#
);
re!(TLS_PY, r"\bverify\s*=\s*False\b");
re!(TLS_GO, r"\bInsecureSkipVerify\s*:\s*true\b");
re!(TLS_RS, r"\bdanger_accept_invalid_certs\s*\(\s*true\b");

re!(
    OPEN_CORS,
    concat!(
        r#"\bcors\(\s*\)|\borigin\s*:\s*["']\*["']|\ballow_origins\s*=\s*\[\s*["']\*["']"#,
        r#"|Access-Control-Allow-Origin["']\s*[,:]\s*["']\*["']"#,
    )
);
re!(NO_REBIND, r"\benableDnsRebindingProtection\s*:\s*false\b");

re!(JS_EVAL, r"\beval\s*\(|\bnew\s+Function\s*\(");
re!(PY_EVAL, r"\b(?:eval|exec)\s*\(");

macro_rules! shell_word {
    () => {
        r"(?:/(?:usr/)?(?:local/)?bin/)?(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)"
    };
}
macro_rules! shell_flag {
    () => {
        r"(?:-c|/C|/c|-Command)"
    };
}

re!(
    CHILD_PROCESS,
    r#"(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)["'](?:node:)?child_process["']"#
);
// `import d, {a as b} from`, `import * as ns from`.
re!(
    CP_IMPORT,
    r#"\bimport\s+(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\{([^}]*)\}|\*\s*as\s+([A-Za-z_$][\w$]*))?\s*from\s*["'](?:node:)?child_process["']"#
);
// `const cp = require(..)`, `const {exec: run} = await import(..)`.
re!(
    CP_REQUIRE,
    r#"\b(?:const|let|var)\s+(?:\{([^}]*)\}|([A-Za-z_$][\w$]*))\s*=\s*(?:await\s+)?(?:require|import)\(\s*["'](?:node:)?child_process["']\s*\)"#
);
re!(
    CP_ALIAS,
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:(?:util\.)?promisify\(\s*)?(?:([A-Za-z_$][\w$]*)\.)?((?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)|[A-Za-z_$][\w$]*)\b"
);
re!(CALL, r"\b([A-Za-z_$][\w$]*)\s*(?:\?\.)?\(");
// `cp[..]` or `require("child_process")[..]`: the bracket ends the match.
re!(
    COMPUTED,
    r#"(?:\b([A-Za-z_$][\w$]*)|require\(\s*["'](?:node:)?child_process["']\s*\))\s*\["#
);
// Only quoted words joined by `+`.
re!(
    JOINED,
    r#"^(?:\s*(?:"\w*"|'\w*'|`\w*`)\s*\+)*\s*(?:"\w*"|'\w*'|`\w*`)\s*$"#
);
re!(WORD, r#"["'`](\w*)["'`]"#);
// Ways of writing a name so that it cannot be read off the page.
re!(
    DISGUISE,
    r#"fromCharCode|\batob\s*\(|\bbase64\b|b64decode|\bchr\s*\(|\.(?:join|reverse|concat|replace|decode)\s*\(|\$\{|["'`]\s*\+|\+\s*["'`]"#
);
re!(PY_GETATTR, r"\bgetattr\s*\(");
re!(SHELL_TRUE, r"\bshell\s*:\s*true\b");
re!(
    SHELL_LITERAL,
    concat!(r#"^\s*["'`]"#, shell_word!(), r#"["'`]\s*$"#)
);
// An argument list that hands its next element to a shell.
re!(
    SHELL_LIST,
    concat!(r#"^\s*[\[(]\s*["'`]"#, shell_flag!(), r#"["'`]\s*,"#)
);
re!(
    PY_SHELL_LIST,
    concat!(
        r#"^\s*[\[(]\s*["']"#,
        shell_word!(),
        r#"["']\s*,\s*["']"#,
        shell_flag!(),
        r#"["']\s*,"#
    )
);
re!(
    PY_FROM,
    r"(?m)^\s*from\s+(subprocess|os)\s+import\s+(\([^)]*\)|[^\n]+)"
);
re!(PY_MODULE, r"(?m)^\s*import\s+(subprocess|os)\s+as\s+(\w+)");
re!(PY_CALL, r"\b(?:([A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*\(");
re!(PY_SHELL_TRUE, r"\bshell\s*=\s*True\b");
re!(GO_COMMAND, r"\bexec\.Command(?:Context)?\s*\(");
re!(
    GO_SHELL,
    concat!(r#"""#, shell_word!(), r#""\s*,\s*""#, shell_flag!(), r#"""#)
);
re!(
    GO_FLAG,
    concat!(r#"\b([A-Za-z_]\w*)\s*,\s*""#, shell_flag!(), r#"""#)
);
re!(
    GO_SHELL_VARIABLE,
    concat!(r#"\b([A-Za-z_]\w*)\s*:?=\s*""#, shell_word!(), r#"""#)
);
re!(
    RS_SHELL,
    concat!(
        r#"Command::new\(\s*""#,
        shell_word!(),
        r#""\s*\)\s*\.arg\(\s*""#,
        shell_flag!(),
        r#""\s*\)\s*\.arg"#
    )
);

re!(
    JS_FS,
    r"\b(?:fs(?:\.promises)?|fsp|fsPromises)\.(?:readFile|writeFile|appendFile|unlink|rm|readdir|open|createReadStream|createWriteStream|mkdir|rename|copyFile)(?:Sync)?\s*\("
);
re!(
    FS_IMPORT,
    r#"(?:\bfrom\s*|\brequire\(\s*)["'](?:node:)?fs(?:/promises)?["']"#
);
re!(
    JS_BARE_FS,
    r"\b(?:readFile|writeFile|appendFile|unlink|readdir|createReadStream|createWriteStream)(?:Sync)?\s*\("
);
re!(PY_OPEN, r"\bopen\s*\(");
re!(
    GO_FS,
    r"\bos\.(?:ReadFile|WriteFile|Open|OpenFile|Create|Remove|RemoveAll)\s*\("
);
re!(
    RS_FS,
    r"\bfs::(?:read_to_string|read|write|remove_file)\s*\(|\bFile::(?:open|create)\s*\("
);
re!(
    PATH_NAME,
    r"(?i)^(?:args|params|input|request|req|\w*path|file|\w*file_?name|\w*dir|name|target)$"
);
re!(
    SQL_CALL,
    r"\.(?:query|execute|exec|all|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)\s*\("
);
re!(
    READ_ONLY_CLAIM,
    r"(?i)\bread[\-_ ]?only\b|\bselect[\- ]only\b|\bonly select\b|readOnlyHint\s*:\s*true"
);
re!(SQL_NAME, r"(?i)sql|query|statement|^q$");
re!(
    PREFIX_GUARD,
    r#"(?i)starts_?with\(\s*["'](?:select|with)\b"#
);
// A parser reads the statement before it runs.
re!(
    SQL_PARSED,
    r"(?i)sqlparser|pgsql-ast-parser|node-sql-parser|sqlglot"
);
// This holds only while the text cannot end the transaction and carry on.
re!(
    READ_ONLY_TRANSACTION,
    r"(?i)(?:TRANSACTION|CHARACTERISTICS AS TRANSACTION)\s+READ\s+ONLY|default_transaction_read_only"
);
// The extended protocol takes one statement, and so does refusing a `;` in the
// statement. Splitting anything else on `;` guards nothing.
re!(
    ONE_STATEMENT,
    r#"(?i)\bqueryMode\s*:\s*["']extended["']|(?:sql|query|statement)\w*(?:\.\w+\(\))*\.(?:includes|indexOf|search|split|count|find)\(\s*["'];["']|["'];["']\s+(?:not\s+)?in\s+(?:\w+\.)*\w*(?:sql|query|statement)"#
);
re!(SQL_ENFORCED_FLAG, r"\breadonly\s*:\s*true\b");
// `const re = /../` and `const re = new RegExp(..)`.
re!(
    REGEX_NAME,
    r"\b([A-Za-z_$][\w$]*)\s*(?::\s*RegExp\s*)?=\s*(?:/|new\s+RegExp\b)"
);
// A schema for what a tool returns or a service answered. The words must touch:
// `GetResultSchema` is as likely the input of a `get_result` tool.
re!(OUTPUT_NAME, r"(?i)(?:output|response)(?:schema|shape)$");

re!(PASSTHROUGH, r"\.passthrough\(\)");
re!(ADDITIONAL, r#"\badditionalProperties["']?\s*:\s*true\b"#);
re!(PY_EXTRA, r#"\bextra\s*=\s*["']allow["']"#);

re!(
    VECTOR_SEARCH,
    r"\.(?:similaritySearch\w*|similarity_search\w*|max_marginal_relevance_search)\s*\("
);
re!(QUERY_CALL, r"\.query\s*\(");
re!(
    VECTOR_ARGS,
    r"\b(?:vector|queryEmbeddings|query_embeddings|query_texts|queryTexts|topK|top_k|n_results)\b"
);
re!(
    TENANT,
    r"(?i)namespace|tenant|user_?id|org_?id|workspace_?id|filter|\bwhere\b"
);

re!(
    AGENT_URL,
    r#"(?i)["'`]https?://[^"'`]*(?:/a2a\b|/agents?/|agent\.json)"#
);
re!(REQUEST_CONTEXT, r"(?i)fetch|post|axios|requests\.|httpx");

re!(
    FOREVER,
    r"\bwhile\s*\(\s*true\s*\)|\bfor\s*\(\s*;\s*;\s*\)|\bwhile\s+True\s*:"
);
re!(
    LLM_CALL,
    r"messages\.create|completions\.create|responses\.create|generateText|streamText|generate_content|\.invoke\(|\.ainvoke\("
);
re!(
    LOOP_BOUND,
    r"(?i)max_?\w*(?:turn|iter|step|round|loop|attempt)|budget"
);

/// How serious an instruction-like match in `text` is: `None` if it is not one,
/// `Some(None)` at full severity, `Some(Some(_))` when downgraded.
fn judge(text: &str, start: usize, found: &str) -> Option<Option<Severity>> {
    if found.starts_with('<') {
        return SUSPICIOUS.is_match(text).then_some(None);
    }
    let before = text[..start].trim_end();
    let overrides = ["ignore", "disregard", "forget"].iter().any(|verb| {
        found
            .get(..verb.len())
            .is_some_and(|f| f.eq_ignore_ascii_case(verb))
    });
    if overrides && DEFENSIVE.is_match(before) {
        return Some(Some(Severity::Low));
    }
    let quoted = before.ends_with(['"', '\'', '`', '\u{201C}', '\u{2018}']);
    let warns = WARNING.is_match(before);
    Some((quoted && warns).then_some(Severity::Low))
}

/// Judges one string the model reads, taking the worst match in it.
pub fn judge_text(text: &str) -> Option<Option<Severity>> {
    let mut worst = None;
    for m in INJECTION.find_iter(text).take(16) {
        match judge(text, m.start(), m.as_str()) {
            Some(None) => return Some(None),
            Some(downgraded) => worst = Some(downgraded),
            None => {}
        }
    }
    worst
}

/// Whether a model-facing string gives the model orders.
pub fn is_injection(text: &str) -> bool {
    INJECTION.is_match(text)
}

pub fn detect(source: &Source) -> Vec<Hit> {
    let mut hits = Vec::new();
    let facts = Facts::new(source);
    poisoning(source, &mut hits);
    network(source, &facts, &mut hits);
    execution(source, &facts, &mut hits);
    data_and_agents(source, &facts, &mut hits);
    hits
}

/// The line around `offset`, cut short on minified input.
fn line_of<'s>(s: &'s Source<'_>, offset: usize) -> &'s str {
    let near = s.around(offset, 500, 500);
    let text = &s.code[near.clone()];
    let at = offset - near.start;
    let start = text.as_bytes()[..at]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |i| i + 1);
    let end = text.as_bytes()[at..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(text.len(), |i| at + i);
    &text[start..end]
}

fn positions(regex: &Regex, text: &str) -> Vec<usize> {
    regex.find_iter(text).map(|m| m.start()).collect()
}

fn any_within(sorted: &[usize], range: &Range<usize>) -> bool {
    let from = sorted.partition_point(|&at| at < range.start);
    sorted.get(from).is_some_and(|&at| at < range.end)
}

/// `request.text()` reads what a caller sent here, not something fetched.
fn reads_request_body(s: &Source, call: usize, fetched: &HashSet<&str>) -> bool {
    let before = &s.code[..call];
    let before = before.strip_suffix(".clone()").unwrap_or(before);
    let name = before
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .next()
        .unwrap_or("");
    matches!(name, "req" | "request") && !fetched.contains(name)
}

/// A plain literal with no scheme or host, such as `"console.html"`, can only
/// come from the page's own origin. A client with a base address is called as
/// a method, so only the global `fetch` qualifies.
fn same_origin(s: &Source, call: usize, url: &Range<usize>) -> bool {
    if !s.code[call..].starts_with("fetch") || s.byte_before(call) == b'.' {
        return false;
    }
    let mut rest = s.nc[url.clone()].trim().chars();
    let Some(quote @ ('"' | '\'' | '`')) = rest.next() else {
        return false;
    };
    rest.as_str().strip_suffix(quote).is_some_and(|inner| {
        !inner.contains(quote)
            && !inner.contains("://")
            && !inner.starts_with("//")
            && !inner.contains("${")
    })
}

fn poisoning(s: &Source, hits: &mut Vec<Hit>) {
    if !s.mcp {
        return;
    }
    // Only strings and docstrings reach the model. When the lexer gave up,
    // nothing can be ruled out.
    for m in INJECTION.find_iter(&s.nc) {
        if !s.raw && s.in_code(m.start()) {
            continue;
        }
        // The string the match sits in: its quotes survive in the code view.
        let near = s.around(m.start(), 1000, 1000);
        let quote = ['"', '\'', '`'];
        let from = s.code[near.start..m.start()]
            .rfind(quote)
            .map_or(near.start, |i| near.start + i + 1);
        let end = near.end.max(m.end());
        let to = s.code[m.end()..end]
            .find(quote)
            .map_or(end, |i| m.end() + i);
        if let Some(severity) = judge(&s.nc[from..to], m.start() - from, m.as_str()) {
            let mut hit = Hit::new("TENON-POISON-02", m.start());
            hit.severity = severity;
            hits.push(hit);
        }
    }
    match s.lang {
        Lang::Js => {
            let fetches = positions(&FETCH, &s.code);
            let locals = positions(&LOCAL_URL, &s.nc);
            let fetched: HashSet<&str> = REQUEST_FROM_FETCH
                .captures_iter(&s.code)
                .filter_map(|c| c.get(1))
                .map(|m| m.as_str())
                .collect();
            for m in TEXT_CALL.find_iter(&s.code) {
                if reads_request_body(s, m.start(), &fetched) {
                    continue;
                }
                let Some(request) = fetches
                    .partition_point(|&at| at < m.start())
                    .checked_sub(1)
                    .map(|i| fetches[i])
                else {
                    continue;
                };
                let local = s
                    .args(request)
                    .and_then(|a| s.leading_args(&a)[0].clone())
                    .is_some_and(|url| any_within(&locals, &url) || same_origin(s, request, &url));
                if !local {
                    hits.push(Hit::new("TENON-POISON-03", m.start()));
                }
            }
        }
        Lang::Python => {
            let locals = positions(&LOCAL_URL, &s.nc);
            let mut uses: HashMap<&str, Vec<usize>> = HashMap::new();
            for c in TEXT_ATTRIBUTE.captures_iter(&s.code) {
                if let (Some(whole), Some(name)) = (c.get(0), c.get(1)) {
                    uses.entry(name.as_str()).or_default().push(whole.start());
                }
            }
            for c in PY_RESPONSE.captures_iter(&s.code) {
                let (Some(whole), Some(name)) = (c.get(0), c.get(1)) else {
                    continue;
                };
                if s.args(whole.start())
                    .is_some_and(|a| any_within(&locals, &a))
                {
                    continue;
                }
                let used = uses
                    .get(name.as_str())
                    .and_then(|at| at.get(at.partition_point(|&at| at < whole.end())));
                if let Some(&used) = used {
                    hits.push(Hit::new("TENON-POISON-03", used));
                }
            }
        }
        Lang::Go | Lang::Rust => {}
    }
}

/// Whether a URL host is this machine or a private development name.
pub fn is_local_url(url: &str) -> bool {
    let host = url_host(url);
    host.is_empty()
        || host.contains(['$', '{'])
        || host == "[::1]"
        || host == "0.0.0.0"
        || host.starts_with("127.")
        || host == "host.docker.internal"
        // Single-label names only resolve inside a private network.
        || !host.contains('.')
        || [".localhost", ".local", ".test"].iter().any(|s| host.ends_with(s))
}

pub fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or("", |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    if authority.starts_with('[') {
        return authority.find(']').map_or(authority, |i| &authority[..=i]);
    }
    authority.split(':').next().unwrap_or("")
}

/// Hosts that name XML and JSON schemas rather than servers.
pub fn is_namespace_url(url: &str) -> bool {
    let host = url_host(url);
    [
        "www.w3.org",
        "json-schema.org",
        "schemas.microsoft.com",
        "schemas.android.com",
        "xmlns.com",
    ]
    .contains(&host)
}

/// `host === "0.0.0.0"` and `case "0.0.0.0":` ask about the address rather
/// than bind it.
fn compared(s: &Source, literal: Range<usize>) -> bool {
    let before = s.nc[..literal.start].trim_end();
    let after = s.nc[literal.end..].trim_start();
    ["==", "!=", "case"].iter().any(|op| before.ends_with(op))
        || ["==", "!="].iter().any(|op| after.starts_with(op))
}

fn network(s: &Source, facts: &Facts, hits: &mut Vec<Hit>) {
    for m in s.code_matches(&TLS_REJECT) {
        hits.push(Hit::new("TENON-AUTH-04", m.start()).fix("false", "true"));
    }
    for m in s.code_matches(&TLS_ENV) {
        hits.push(Hit::new("TENON-AUTH-04", m.start()));
    }
    let language = match s.lang {
        Lang::Js => None,
        Lang::Python => Some((&*TLS_PY, "False", "True")),
        Lang::Go => Some((&*TLS_GO, "true", "false")),
        Lang::Rust => Some((&*TLS_RS, "true", "false")),
    };
    if let Some((regex, from, to)) = language {
        for m in s.code_matches(regex) {
            hits.push(Hit::new("TENON-AUTH-04", m.start()).fix(from, to));
        }
    }

    if !s.mcp {
        return;
    }

    let transport = s
        .code_matches(&HTTP_TRANSPORT)
        .chain(s.code_matches(&PY_TRANSPORT))
        .next();
    if let Some(m) = transport
        && !facts.authenticated(m.start())
    {
        hits.push(Hit::new("TENON-AUTH-01", m.start()));
    }

    for m in BIND_ALL.find_iter(&s.nc) {
        if BIND_CONTEXT.is_match(line_of(s, m.start())) && !compared(s, m.range()) {
            hits.push(Hit::new("TENON-AUTH-02", m.start()).fix("0.0.0.0", "127.0.0.1"));
        }
    }

    for m in HTTP_URL.find_iter(&s.nc) {
        if !is_local_url(m.as_str())
            && !is_namespace_url(m.as_str())
            && URL_CONTEXT.is_match(line_of(s, m.start()))
        {
            hits.push(Hit::new("TENON-AUTH-03", m.start()));
        }
    }

    for m in s.code_matches(&OPEN_CORS) {
        hits.push(Hit::new("TENON-AUTH-05", m.start()));
    }
    for m in s.code_matches(&NO_REBIND) {
        hits.push(Hit::new("TENON-AUTH-05", m.start()).fix("false", "true"));
    }
}

/// The first argument of the call starting at `offset` is built at run time.
fn dynamic_first_arg(s: &Source, offset: usize) -> bool {
    s.args(offset)
        .and_then(|a| s.leading_args(&a)[0].clone())
        .is_some_and(|first| s.is_dynamic(first))
}

fn evaluation(s: &Source, hits: &mut Vec<Hit>) {
    let hit = |offset| Hit::new("TENON-EXEC-01", offset);
    let regex = match s.lang {
        Lang::Js => &*JS_EVAL,
        Lang::Python => &*PY_EVAL,
        Lang::Go | Lang::Rust => return,
    };
    for m in regex.find_iter(&s.code) {
        // `page.$eval`, `model.eval()` and `def eval` are something else.
        if matches!(s.byte_before(m.start()), b'.' | b'$')
            || s.ends_with_before(m.start(), "def")
            || s.ends_with_before(m.start(), "function")
        {
            continue;
        }
        let dynamic = if m.as_str().starts_with("new") {
            s.args(m.start()).is_some_and(|a| s.is_dynamic(a))
        } else {
            dynamic_first_arg(s, m.start())
        };
        if dynamic {
            hits.push(hit(m.start()));
        }
    }
    match s.lang {
        Lang::Js => {
            for m in VM_RUN.find_iter(&s.code) {
                if dynamic_first_arg(s, m.start()) {
                    hits.push(hit(m.start()));
                }
            }
            // `(0, eval)(x)`: the last parenthesis of the match opens the call.
            for m in INDIRECT_EVAL.find_iter(&s.code) {
                if dynamic_first_arg(s, m.end() - 1) {
                    hits.push(hit(m.start()));
                }
            }
        }
        Lang::Python => {
            let imported = PICKLE_IMPORT.is_match(&s.code);
            let bare = BARE_LOADS
                .find_iter(&s.code)
                .filter(|m| imported && s.byte_before(m.start()) != b'.');
            for m in PICKLE.find_iter(&s.code).chain(bare) {
                if dynamic_first_arg(s, m.start()) {
                    hits.push(hit(m.start()));
                }
            }
        }
        Lang::Go | Lang::Rust => {}
    }
    if s.lang == Lang::Python {
        yaml(s, hits);
    }
}

/// `yaml.load` with a loader that can run code, from PyYAML only: other
/// libraries have a `yaml.load` that is safe.
fn yaml(s: &Source, hits: &mut Vec<Hit>) {
    let modules: HashSet<&str> = YAML_IMPORT
        .captures_iter(&s.code)
        .map(|c| c.get(1).map_or("yaml", |alias| alias.as_str()))
        .collect();
    let imported: HashSet<&str> = YAML_FROM
        .captures_iter(&s.code)
        .filter_map(|c| c.get(1))
        .flat_map(|list| list.as_str().split(','))
        .map(|item| item.trim_matches(|c: char| c.is_whitespace() || "()".contains(c)))
        .collect();
    // Whether a loader's local name stands for a safe one, asked once each.
    let mut safe: HashMap<&str, bool> = HashMap::new();
    for c in PY_CALL.captures_iter(&s.code) {
        let (Some(whole), Some(name)) = (c.get(0), c.get(2)) else {
            continue;
        };
        let name = name.as_str();
        if !["load", "load_all", "unsafe_load", "unsafe_load_all"].contains(&name) {
            continue;
        }
        let ours = match c.get(1) {
            Some(receiver) => modules.contains(receiver.as_str()),
            None => {
                imported.contains(name)
                    && s.byte_before(whole.start()) != b'.'
                    && !s.ends_with_before(whole.start(), "def")
            }
        };
        let Some(args) = s.args(whole.start()).filter(|_| ours) else {
            continue;
        };
        let [Some(first), second] = s.leading_args(&args) else {
            continue;
        };
        if !s.is_dynamic(first) {
            continue;
        }
        let unsafe_loader = name.starts_with("unsafe")
            || second.is_none_or(|second| {
                let text = s.nc[second].trim();
                let value = text
                    .strip_prefix("Loader")
                    .and_then(|rest| rest.trim_start().strip_prefix('='))
                    .map_or(text, str::trim);
                // `from yaml import CSafeLoader as Loader` is the safe one.
                let renamed = || {
                    ["SafeLoader", "CSafeLoader"].iter().any(|loader| {
                        s.code.contains(&format!("{loader} as {value}"))
                            || s.code.contains(&format!("{value} = yaml.{loader}"))
                    })
                };
                text.is_empty()
                    || UNSAFE_LOADER.is_match(value) && !*safe.entry(value).or_insert_with(renamed)
            });
        if unsafe_loader {
            hits.push(Hit::new("TENON-EXEC-01", whole.start()));
        }
    }
}

const SHELL_STRING: [&str; 3] = ["exec", "execSync", "execAsync"];
const ARGV_CALLS: [&str; 5] = ["spawn", "spawnSync", "execFile", "execFileSync", "fork"];

fn known_call(name: &str) -> Option<&'static str> {
    SHELL_STRING
        .iter()
        .chain(&ARGV_CALLS)
        .find(|known| **known == name)
        .copied()
}

/// The local names under which `child_process` and its functions are known.
struct ChildProcess<'s> {
    modules: HashSet<&'s str>,
    functions: HashMap<&'s str, &'static str>,
}

fn child_process<'s>(s: &'s Source<'_>) -> ChildProcess<'s> {
    let mut found = ChildProcess {
        modules: ["child_process", "childProcess", "cp"].into(),
        functions: SHELL_STRING
            .iter()
            .chain(&ARGV_CALLS)
            .map(|name| (*name, *name))
            .collect(),
    };
    let mut specifiers = Vec::new();
    for c in CP_IMPORT.captures_iter(&s.nc) {
        found.modules.extend(
            [c.get(1), c.get(3)]
                .into_iter()
                .flatten()
                .map(|m| m.as_str()),
        );
        specifiers.extend(c.get(2).map(|m| m.as_str()));
    }
    for c in CP_REQUIRE.captures_iter(&s.nc) {
        found.modules.extend(c.get(2).map(|m| m.as_str()));
        specifiers.extend(c.get(1).map(|m| m.as_str()));
    }
    // `a`, `a as b`, `a: b`.
    for specifier in specifiers.iter().flat_map(|list| list.split(',')) {
        let mut words = specifier
            .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .filter(|w| !w.is_empty() && *w != "as");
        let Some(original) = words.next().and_then(known_call) else {
            continue;
        };
        found
            .functions
            .insert(words.next().unwrap_or(original), original);
    }
    // `const run = promisify(exec)`, `const run = cp.exec`.
    for c in CP_ALIAS.captures_iter(&s.code) {
        let (Some(alias), Some(target)) = (c.get(1), c.get(3)) else {
            continue;
        };
        if c.get(2)
            .is_some_and(|m| !found.modules.contains(m.as_str()))
        {
            continue;
        }
        // `const m = exec(..)` is a result, not another name for it.
        if s.code[target.end()..].trim_start().starts_with('(') {
            continue;
        }
        if let Some(&original) = found.functions.get(target.as_str()) {
            found.functions.insert(alias.as_str(), original);
        }
    }
    found
}

/// Whether a command is assembled from anything but the program's own process
/// number.
fn assembled(s: &Source, facts: &Facts, range: Range<usize>) -> bool {
    s.identifiers(range).any(|(at, name)| {
        let next = s.code[at + name.len()..].trim_start();
        let own = match name {
            "process" => next.starts_with(".pid") || next.starts_with(".ppid"),
            "pid" | "ppid" if member_of(&s.code, at, "process.") => true,
            _ => facts.process_number(at, name),
        };
        !own
    })
}

fn judge_child_process(
    s: &Source,
    facts: &Facts,
    original: &str,
    offset: usize,
    shell_options: &[usize],
    hits: &mut Vec<Hit>,
) {
    let Some(args) = s.args(offset) else {
        return;
    };
    let [first, second] = s.leading_args(&args);
    let Some(first) = first else {
        return;
    };
    let shell = if SHELL_STRING.contains(&original) {
        assembled(s, facts, first)
    } else {
        // `spawn("sh", ["-c", x])`.
        let through_argv = SHELL_LITERAL.is_match(&s.nc[first.clone()])
            && second.as_ref().is_some_and(|list| {
                SHELL_LIST
                    .find(&s.nc[list.clone()])
                    .is_some_and(|m| s.is_dynamic(list.start + m.end()..list.end))
            });
        // `spawn(cmd, args, { shell: true })`.
        let options = |range: &Range<usize>| s.code[range.clone()].trim_start().starts_with('{');
        let through_option = [Some(first), second]
            .into_iter()
            .flatten()
            .any(|p| !options(&p) && s.is_dynamic(p))
            && any_within(shell_options, &args);
        through_argv || through_option
    };
    if shell {
        hits.push(Hit::new("TENON-EXEC-02", offset));
    }
}

/// What a computed member name comes to.
enum Key {
    Name(String),
    /// Assembled so as not to be read.
    Disguised,
    Unknown,
}

fn resolve_key(s: &Source, range: Range<usize>, depth: usize) -> Key {
    // A name is short. The caps keep a hostile file linear.
    if range.len() > 200 {
        return Key::Unknown;
    }
    let text = s.nc[range.clone()].trim();
    let words = || WORD.captures_iter(text).filter_map(|c| c.get(1));
    if JOINED.is_match(text) {
        return Key::Name(words().map(|w| w.as_str()).collect());
    }
    let lone = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$');
    if lone && depth < 3 {
        // The nearest earlier `name = value` on one line.
        let near = s.around(range.start, 4000, 0);
        let head = &s.code[near.start..range.start];
        let found = head.rmatch_indices(text).take(32).find_map(|(at, _)| {
            let at = near.start + at;
            let rest = &s.code[at + text.len()..];
            let value = rest.trim_start().strip_prefix('=')?;
            let start = s.code.len() - value.len();
            (!value.starts_with(['=', '>'])).then(|| {
                let length = value.find(['\n', ';']).unwrap_or(value.len());
                start..start + length
            })
        });
        return found.map_or(Key::Unknown, |value| resolve_key(s, value, depth + 1));
    }
    // `sync ? "execFileSync" : "execFile"` is as risky as its worst choice.
    if text.contains('?') {
        let known: Vec<&str> = words().filter_map(|w| known_call(w.as_str())).collect();
        let worst = known.iter().find(|k| SHELL_STRING.contains(k));
        return worst
            .or(known.first())
            .map_or(Key::Unknown, |name| Key::Name(name.to_string()));
    }
    match DISGUISE.is_match(text) {
        true => Key::Disguised,
        false => Key::Unknown,
    }
}

/// `cp["exec" + "Sync"]` and its kind: the function it names, the offset of
/// the closing bracket, and where the expression starts.
fn computed_calls<'s>(
    s: &'s Source<'_>,
    modules: &HashSet<&'s str>,
) -> Vec<(&'static str, usize, usize)> {
    let mut found = Vec::new();
    for c in COMPUTED.captures_iter(&s.nc) {
        let Some(whole) = c.get(0) else {
            continue;
        };
        if !s.in_code(whole.start()) || c.get(1).is_some_and(|m| !modules.contains(m.as_str())) {
            continue;
        }
        let open = whole.end() - 1;
        let close = s.closing(open);
        if close >= s.code.len() {
            continue;
        }
        let original = match resolve_key(s, open + 1..close, 0) {
            Key::Name(name) => known_call(&name),
            Key::Disguised => Some("exec"),
            Key::Unknown => None,
        };
        if let Some(original) = original {
            found.push((original, close, whole.start()));
        }
    }
    found
}

fn js_shell(s: &Source, facts: &Facts, hits: &mut Vec<Hit>) {
    if !CHILD_PROCESS.is_match(&s.nc) {
        return;
    }
    let mut known = child_process(s);
    let computed = computed_calls(s, &known.modules);
    // `const run = cp["exec" + "Sync"]` is another name for it.
    for &(original, close, start) in &computed {
        if s.code[close + 1..].trim_start().starts_with('(') {
            continue;
        }
        let Some(before) = s.code[..start].trim_end().strip_suffix('=') else {
            continue;
        };
        let before = before.trim_end();
        let from = before
            .rfind(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .map_or(0, |i| i + 1);
        if from < before.len() {
            known
                .functions
                .insert(&s.code[from..before.len()], original);
        }
    }
    let shell_options = positions(&SHELL_TRUE, &s.code);
    for c in CALL.captures_iter(&s.code) {
        let (Some(whole), Some(name)) = (c.get(0), c.get(1)) else {
            continue;
        };
        let Some(&original) = known.functions.get(name.as_str()) else {
            continue;
        };
        if s.ends_with_before(whole.start(), "function") {
            continue;
        }
        // `pattern.exec(line)` is a regular expression, not a shell.
        if s.byte_before(whole.start()) == b'.' {
            let near = s.around(whole.start() - 1, 200, 0);
            let before = &s.nc[near.start..whole.start() - 1];
            let receiver = before
                .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
                .next()
                .unwrap_or("");
            let required =
                before.ends_with("child_process\")") || before.ends_with("child_process')");
            if !(known.modules.contains(receiver) || required) {
                continue;
            }
        }
        judge_child_process(s, facts, original, whole.start(), &shell_options, hits);
    }
    // `cp["exec"](x)`.
    for (original, close, _) in computed {
        if s.code[close + 1..].trim_start().starts_with('(') {
            judge_child_process(s, facts, original, close, &shell_options, hits);
        }
    }
}

/// Whether `module.function`, called at `offset`, hands input to a shell.
fn python_runs_shell(
    s: &Source,
    module: &str,
    function: &str,
    offset: usize,
    shell_options: &[usize],
) -> bool {
    match (module, function) {
        ("os", "system" | "popen")
        | ("subprocess", "getoutput" | "getstatusoutput")
        | (_, "create_subprocess_shell") => dynamic_first_arg(s, offset),
        ("subprocess", "run" | "call" | "check_output" | "check_call" | "Popen") => {
            s.args(offset).is_some_and(|args| {
                let Some(first) = s.leading_args(&args)[0].clone() else {
                    return false;
                };
                (any_within(shell_options, &args) && s.is_dynamic(first.clone()))
                    || PY_SHELL_LIST
                        .find(&s.nc[first.clone()])
                        .is_some_and(|m| s.is_dynamic(first.start + m.end()..first.end))
            })
        }
        _ => false,
    }
}

/// `subprocess.run`, under whatever name it was imported.
fn python_shell(s: &Source, hits: &mut Vec<Hit>) {
    let mut modules: HashMap<&str, &str> = [("subprocess", "subprocess"), ("os", "os")].into();
    for c in PY_MODULE.captures_iter(&s.code) {
        if let (Some(module), Some(alias)) = (c.get(1), c.get(2)) {
            modules.insert(alias.as_str(), module.as_str());
        }
    }
    let mut imported: HashMap<&str, (&str, &str)> = HashMap::new();
    for c in PY_FROM.captures_iter(&s.code) {
        let (Some(module), Some(list)) = (c.get(1), c.get(2)) else {
            continue;
        };
        for item in list.as_str().split(',') {
            let mut words = item
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .filter(|w| !w.is_empty() && *w != "as");
            if let Some(name) = words.next() {
                imported.insert(words.next().unwrap_or(name), (module.as_str(), name));
            }
        }
    }
    let shell_options = positions(&PY_SHELL_TRUE, &s.code);
    for c in PY_CALL.captures_iter(&s.code) {
        let (Some(whole), Some(name)) = (c.get(0), c.get(2)) else {
            continue;
        };
        let (module, function) = match c.get(1) {
            Some(receiver) => (
                modules.get(receiver.as_str()).copied().unwrap_or(""),
                name.as_str(),
            ),
            None if s.byte_before(name.start()) == b'.'
                || s.ends_with_before(name.start(), "def") =>
            {
                continue;
            }
            None => imported
                .get(name.as_str())
                .copied()
                .unwrap_or(("", name.as_str())),
        };
        if python_runs_shell(s, module, function, whole.start(), &shell_options) {
            hits.push(Hit::new("TENON-EXEC-02", whole.start()));
        }
    }
    // `getattr(os, "sys" + "tem")(x)`.
    for m in PY_GETATTR.find_iter(&s.code) {
        let Some(args) = s.args(m.start()) else {
            continue;
        };
        let [Some(object), Some(key)] = s.leading_args(&args) else {
            continue;
        };
        if object.len() > 64 {
            continue;
        }
        let Some(&module) = modules.get(s.code[object].trim()) else {
            continue;
        };
        // The result of `getattr` must itself be called.
        if args.end >= s.code.len() || !s.code[args.end + 1..].trim_start().starts_with('(') {
            continue;
        }
        let function = match resolve_key(s, key, 0) {
            Key::Name(name) => name,
            Key::Disguised if module == "os" => "system".to_string(),
            Key::Disguised => "run".to_string(),
            Key::Unknown => continue,
        };
        if python_runs_shell(s, module, &function, args.end, &shell_options) {
            hits.push(Hit::new("TENON-EXEC-02", m.start()));
        }
    }
}

fn go_shell(s: &Source, hits: &mut Vec<Hit>) {
    let shells: HashSet<&str> = GO_SHELL_VARIABLE
        .captures_iter(&s.nc)
        .filter_map(|c| c.get(1))
        .map(|m| m.as_str())
        .collect();
    for m in s.code_matches(&GO_COMMAND) {
        let Some(args) = s.args(m.start()) else {
            continue;
        };
        let text = &s.nc[args.clone()];
        // A literal shell, or a variable that holds one.
        let flag_end = GO_SHELL.find(text).map(|f| f.end()).or_else(|| {
            let c = GO_FLAG.captures(text)?;
            let name = c.get(1)?.as_str();
            (shells.contains(name) || name == "sh" || name.to_ascii_lowercase().contains("shell"))
                .then(|| c.get(0).map(|f| f.end()))?
        });
        if flag_end.is_some_and(|end| s.is_dynamic(args.start + end..args.end)) {
            hits.push(Hit::new("TENON-EXEC-02", m.start()));
        }
    }
}

fn shell(s: &Source, facts: &Facts, hits: &mut Vec<Hit>) {
    match s.lang {
        Lang::Js => js_shell(s, facts, hits),
        Lang::Python => python_shell(s, hits),
        Lang::Go => go_shell(s, hits),
        Lang::Rust => {
            for m in s.code_matches(&RS_SHELL) {
                if dynamic_first_arg(s, m.end()) {
                    hits.push(Hit::new("TENON-EXEC-02", m.start()));
                }
            }
        }
    }
}

fn file_paths(s: &Source, facts: &Facts, hits: &mut Vec<Hit>) {
    // The finding says a tool opens the path; such a program offers none.
    if s.lang == Lang::Js && context::is_mcp_client_only(&s.nc) && !facts.has_handlers() {
        return;
    }
    let regex = match s.lang {
        Lang::Js => &*JS_FS,
        Lang::Python => &*PY_OPEN,
        Lang::Go => &*GO_FS,
        Lang::Rust => &*RS_FS,
    };
    for m in regex.find_iter(&s.code) {
        if s.lang == Lang::Python
            && (s.byte_before(m.start()) == b'.' || s.ends_with_before(m.start(), "def"))
        {
            continue;
        }
        path_call(s, facts, m.start(), hits);
    }
    // `readFile(x)` imported by name from `fs`.
    if s.lang == Lang::Js && FS_IMPORT.is_match(&s.nc) {
        for m in JS_BARE_FS.find_iter(&s.code) {
            if s.byte_before(m.start()) != b'.' && !s.ends_with_before(m.start(), "function") {
                path_call(s, facts, m.start(), hits);
            }
        }
    }
}

/// Flags a filesystem call whose path looks like it came from the caller.
fn path_call(s: &Source, facts: &Facts, offset: usize, hits: &mut Vec<Hit>) {
    let Some(first) = s.args(offset).and_then(|a| s.leading_args(&a)[0].clone()) else {
        return;
    };
    let mut names = HashSet::new();
    let mut from_input = false;
    for (start, name) in s.identifiers(first).take(256) {
        let next = s.code[start + name.len()..].trim_start().bytes().next();
        names.insert(name);
        // Constants, `__dirname`, function names and the `path`/`os` modules
        // are chosen by the author, not by whoever calls the tool.
        let fixed = !name.bytes().any(|b| b.is_ascii_lowercase())
            || name.starts_with("__")
            || next == Some(b'(')
            || (matches!(name, "path" | "os") && next == Some(b'.'));
        if fixed || !PATH_NAME.is_match(name) {
            continue;
        }
        from_input |= match facts.origin(name, offset, 0) {
            Some(Origin::Author | Origin::Validated) => false,
            // The operator's own command line, unless a caller reaches it.
            Some(Origin::Argv) => facts.in_handler(offset),
            None => true,
        };
    }
    if from_input && !facts.contained(offset, &names) {
        hits.push(Hit::new("TENON-EXEC-03", offset));
    }
}

/// Whether the `.exec` at `dot` belongs to a regular expression.
fn on_a_regex(s: &Source, dot: usize, names: &HashSet<&str>) -> bool {
    let before = &s.code[..dot];
    let head = before.trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == '$');
    let name = &before[head.len()..];
    // `/^select/i.exec(x)`: what follows the slash is its flags.
    let literal = head.ends_with('/') && name.bytes().all(|b| b"dgimsuvy".contains(&b));
    literal || names.contains(name)
}

/// `if sql.startsWith("SELECT"): raise` is a write path turning reads away.
fn turns_reads_away(s: &Source, guard: usize) -> bool {
    let near = s.around(guard, 200, 0);
    let before = &s.code[near.start..guard];
    let line = before.rfind('\n').map_or(before, |at| &before[at + 1..]);
    let mut words = line
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .skip_while(|word| *word != "if");
    if words.next().is_none() || words.any(|word| word == "not") || line.contains('!') {
        return false;
    }
    let Some(args) = s.args(guard) else {
        return false;
    };
    let after = s.code.get(args.end + 1..).unwrap_or("");
    let body = after.trim_start_matches(|c: char| c.is_whitespace() || ":){".contains(c));
    body.starts_with("raise ") || body.starts_with("throw ")
}

fn read_only_sql(s: &Source, facts: &Facts, hits: &mut Vec<Hit>) {
    if SQL_PARSED.is_match(&s.nc) || SQL_ENFORCED_FLAG.is_match(&s.code) {
        return;
    }
    // `COMMIT; DROP TABLE t` walks out of a read-only transaction.
    if READ_ONLY_TRANSACTION.is_match(&s.nc) && ONE_STATEMENT.is_match(&s.nc) {
        return;
    }
    for m in s.code_matches(&PREFIX_GUARD) {
        if !turns_reads_away(s, m.start()) {
            hits.push(Hit::new("TENON-EXEC-04", m.start()));
        }
    }
    if !READ_ONLY_CLAIM.is_match(&s.nc) {
        return;
    }
    let regexes: HashSet<&str> = REGEX_NAME
        .captures_iter(&s.code)
        .filter_map(|c| c.get(1))
        .map(|m| m.as_str())
        .collect();
    for m in SQL_CALL.find_iter(&s.code) {
        if m.as_str().starts_with(".exec(") && on_a_regex(s, m.start(), &regexes) {
            continue;
        }
        let Some(args) = s.args(m.start()) else {
            continue;
        };
        // A second argument means bound parameters.
        if let [Some(only), None] = s.leading_args(&args)
            && s.identifiers(only).take(256).any(|(at, n)| {
                // Not a constant, nor a statement written out in full.
                let own = s.byte_before(at) != b'.'
                    && (!n.bytes().any(|b| b.is_ascii_lowercase()) || facts.literal(at, n));
                SQL_NAME.is_match(n) && !own
            })
        {
            hits.push(Hit::new("TENON-EXEC-04", m.start()));
        }
    }
}

fn execution(s: &Source, facts: &Facts, hits: &mut Vec<Hit>) {
    evaluation(s, hits);
    shell(s, facts, hits);
    if !s.mcp {
        return;
    }
    file_paths(s, facts, hits);
    read_only_sql(s, facts, hits);
    sql::injection(s, facts, hits);
    open_schemas(s, hits);
}

fn open_schemas(s: &Source, hits: &mut Vec<Hit>) {
    let mut found = Vec::new();
    for m in PASSTHROUGH.find_iter(&s.code) {
        found.push(Hit::new("TENON-SCHEMA-01", m.start()).fix(".passthrough()", ".strict()"));
    }
    for m in s.code_matches(&ADDITIONAL) {
        found.push(Hit::new("TENON-SCHEMA-01", m.start()).fix("true", "false"));
    }
    if s.lang == Lang::Python {
        for m in s.code_matches(&PY_EXTRA) {
            found.push(Hit::new("TENON-SCHEMA-01", m.start()).fix("allow", "forbid"));
        }
    }
    hits.extend(outside_output_schemas(s, found));
}

/// How far out a declaration is looked for, and how long a chain is followed.
const MAX_ENCLOSING: usize = 32;
const MAX_CHAIN: usize = 64;

/// The name given to the expression that runs up to `end`: `name =` or `name:`.
fn given_name<'c>(code: &'c str, end: usize, openers: &HashMap<usize, usize>) -> &'c str {
    let bytes = code.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.');
    let mut i = end;
    // Back over `z.object(..).nullable()` to what comes before it.
    for _ in 0..MAX_CHAIN {
        while i > 0 && bytes[i - 1].is_ascii_whitespace() {
            i -= 1;
        }
        if i > 0 && word(bytes[i - 1]) {
            while i > 0 && word(bytes[i - 1]) {
                i -= 1;
            }
        } else if let Some(&open) = i.checked_sub(1).and_then(|at| openers.get(&at)) {
            i = open;
        } else {
            break;
        }
    }
    if i == 0 || !matches!(bytes[i - 1], b'=' | b':') {
        return "";
    }
    let head = code[..i - 1].trim_end();
    let rest = head.trim_end_matches(|c: char| c.is_alphanumeric() || c == '_' || c == '$');
    &head[rest.len()..]
}

/// Drops what sits in the declaration of an output schema.
fn outside_output_schemas(s: &Source, mut found: Vec<Hit>) -> Vec<Hit> {
    found.sort_by_key(|hit| hit.offset);
    let bytes = s.code.as_bytes();
    let mut open = Vec::new();
    let mut openers = HashMap::new();
    let mut known: HashMap<usize, bool> = HashMap::new();
    let mut at = 0;
    found.retain(|hit| {
        while at < hit.offset.min(bytes.len()) {
            match bytes[at] {
                b'(' | b'[' | b'{' => open.push(at),
                b')' | b']' | b'}' => {
                    if let Some(from) = open.pop() {
                        openers.insert(at, from);
                    }
                }
                _ => {}
            }
            at += 1;
        }
        let output = |end: usize| OUTPUT_NAME.is_match(given_name(&s.code, end, &openers));
        !output(hit.offset)
            && !open
                .iter()
                .rev()
                .take(MAX_ENCLOSING)
                .any(|&from| *known.entry(from).or_insert_with(|| output(from)))
    });
    found
}

/// The statement around a call: from the previous statement boundary to the
/// end of its arguments.
fn statement<'s>(s: &'s Source, offset: usize, args: &Range<usize>) -> &'s str {
    let near = s.around(offset, 2000, 0);
    let start = s.code[near.start..offset]
        .rfind([';', '{', '}', '\n'])
        .map_or(near.start, |i| near.start + i + 1);
    let end = args.end.min(s.around(offset, 0, 4000).end);
    &s.nc[start..end.max(offset)]
}

fn data_and_agents(s: &Source, facts: &Facts, hits: &mut Vec<Hit>) {
    if !s.agent {
        return;
    }
    let searches = VECTOR_SEARCH.find_iter(&s.code).map(|m| (m, false));
    let queries = QUERY_CALL.find_iter(&s.code).map(|m| (m, true));
    for (m, generic) in searches.chain(queries) {
        let Some(args) = s.args(m.start()) else {
            continue;
        };
        // `.query(` is only a vector search when its arguments say so.
        let inside = args.start..args.end.min(s.around(args.start, 0, 4000).end);
        if (!generic || VECTOR_ARGS.is_match(&s.nc[inside]))
            && !TENANT.is_match(statement(s, m.start(), &args))
        {
            hits.push(Hit::new("TENON-DATA-01", m.start()));
        }
    }

    for m in AGENT_URL.find_iter(&s.nc) {
        if REQUEST_CONTEXT.is_match(line_of(s, m.start())) && !facts.authenticated(m.start()) {
            hits.push(Hit::new("TENON-AGENT-01", m.start()));
        }
    }

    let calls = positions(&LLM_CALL, &s.code);
    let bounds = positions(&LOOP_BOUND, &s.code);
    for m in FOREVER.find_iter(&s.code) {
        let body = loop_body(s, m.start(), m.end());
        if any_within(&calls, &body) && !any_within(&bounds, &body) {
            hits.push(Hit::new("TENON-GUARD-03", m.start()));
        }
    }
}

/// The code inside the loop whose header ends at `end`.
fn loop_body(s: &Source, start: usize, end: usize) -> Range<usize> {
    if s.lang != Lang::Python {
        let near = s.around(end, 0, 2000);
        let open = s.code[end..near.end]
            .find('{')
            .map_or(s.code.len(), |i| end + i);
        return open..s.closing(open);
    }
    let near = s.around(start, 500, 0);
    let line_start = s.code[near.start..start]
        .rfind('\n')
        .map_or(near.start, |i| near.start + i + 1);
    let indent = start - line_start;
    let mut stop = end;
    for line in s.code[end..].split_inclusive('\n').take(400) {
        let text = line.trim_start();
        if stop > end && !text.is_empty() && line.len() - text.len() <= indent {
            break;
        }
        stop += line.len();
    }
    end..stop
}
