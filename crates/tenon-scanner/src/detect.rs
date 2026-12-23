//! Rules that read source code.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::lex::Lang;
use crate::source::Source;

#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: &'static str,
    pub offset: usize,
    /// `(from, to)` on the offending line, when a safe mechanical fix exists.
    pub fix: Option<(String, String)>,
}

impl Hit {
    pub fn new(rule: &'static str, offset: usize) -> Self {
        Self {
            rule,
            offset,
            fix: None,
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

re!(TEXT_CALL, r"\.text\(\)");
re!(FETCH, r"\b(?:fetch|axios(?:\.\w+)?|got)\s*\(");
re!(
    PY_RESPONSE,
    r"\b(\w+)\s*=\s*(?:await\s+)?(?:requests|httpx|client|session)\.(?:get|post)\s*\("
);
re!(TEXT_ATTRIBUTE, r"\b(\w+)\.text\b");
re!(LOCAL_URL, r"127\.0\.0\.1|localhost|\[::1\]|0\.0\.0\.0");

re!(
    HTTP_TRANSPORT,
    r"\bnew\s+(?:StreamableHTTPServerTransport|SSEServerTransport)\b|\bNew(?:SSE|StreamableHTTP)Server\s*\(|\bStreamableHttpService\b"
);
re!(
    PY_TRANSPORT,
    r#"\btransport\s*=\s*["'](?:sse|streamable-http|http)["']"#
);
re!(
    AUTH_EVIDENCE,
    r"(?i)authorization|bearer|verify_?token|authenticat|auth_?provider|\bauth\s*=|(?:headers|\breq\.|\brequest\.)[^\n]{0,60}api[_\-]?key|(?:verify|require|check)_?api_?key|oauth|\bjwt\b|x-api-key|\bmtls\b|signature"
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

re!(
    CHILD_PROCESS,
    r#"(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*)["'](?:node:)?child_process["']"#
);
re!(JS_SHELL, r"\b(?:exec|execSync|execAsync)\s*\(");
re!(
    JS_SPAWN,
    r"\b(?:spawn|spawnSync|execFile|execFileSync|fork)\s*\("
);
re!(SHELL_TRUE, r"\bshell\s*:\s*true\b");
re!(
    PY_SYSTEM,
    r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.get(?:status)?output\s*\(|\bcreate_subprocess_shell\s*\("
);
re!(
    PY_SUBPROCESS,
    r"\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\("
);
re!(PY_SHELL_TRUE, r"\bshell\s*=\s*True\b");
re!(GO_COMMAND, r"\bexec\.Command(?:Context)?\s*\(");
re!(
    GO_SHELL,
    r#""(?:sh|bash|zsh|cmd|powershell)"\s*,\s*"(?:-c|/C|/c|-Command)""#
);
re!(
    RS_SHELL,
    r#"Command::new\(\s*"(?:sh|bash|zsh|cmd|powershell)"\s*\)\s*\.arg\(\s*"(?:-c|/C|/c|-Command)"\s*\)\s*\.arg"#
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
    CONTAINMENT,
    r"\.startsWith\(\s*[A-Za-z_]|\.startswith\(\s*[A-Za-z_]|\.starts_with\(|\bis_relative_to\(|\brelative\(|\brealpath|\bcommonpath\(|\bstrings\.HasPrefix\("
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
re!(
    SQL_ENFORCED,
    r"(?i)(?:TRANSACTION|CHARACTERISTICS AS TRANSACTION)\s+READ\s+ONLY|default_transaction_read_only|sqlparser|pgsql-ast-parser|node-sql-parser|sqlglot"
);
re!(SQL_ENFORCED_FLAG, r"\breadonly\s*:\s*true\b");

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

/// Whether a model-facing string gives the model orders.
pub fn is_injection(text: &str) -> bool {
    INJECTION.is_match(text)
}

pub fn detect(source: &Source) -> Vec<Hit> {
    let mut hits = Vec::new();
    poisoning(source, &mut hits);
    network(source, &mut hits);
    execution(source, &mut hits);
    data_and_agents(source, &mut hits);
    hits
}

fn line_of(text: &str, offset: usize) -> &str {
    let start = text[..offset].rfind('\n').map_or(0, |i| i + 1);
    let end = text[offset..].find('\n').map_or(text.len(), |i| offset + i);
    &text[start..end]
}

fn poisoning(s: &Source, hits: &mut Vec<Hit>) {
    if !s.mcp {
        return;
    }
    // Only strings and docstrings reach the model.
    for m in INJECTION.find_iter(&s.nc) {
        if !s.in_code(m.start()) {
            hits.push(Hit::new("TENON-POISON-02", m.start()));
        }
    }
    match s.lang {
        Lang::Js => {
            for m in TEXT_CALL.find_iter(&s.code) {
                let Some(request) = FETCH.find_iter(&s.code[..m.start()]).last() else {
                    continue;
                };
                let local = s
                    .args(request.start())
                    .and_then(|a| s.split_args(a).first().cloned())
                    .is_some_and(|url| LOCAL_URL.is_match(&s.nc[url]));
                if !local {
                    hits.push(Hit::new("TENON-POISON-03", m.start()));
                }
            }
        }
        Lang::Python => {
            for c in PY_RESPONSE.captures_iter(&s.code) {
                let (Some(whole), Some(name)) = (c.get(0), c.get(1)) else {
                    continue;
                };
                let local = s
                    .args(whole.start())
                    .is_some_and(|a| LOCAL_URL.is_match(&s.nc[a]));
                if local {
                    continue;
                }
                let used = TEXT_ATTRIBUTE
                    .captures_iter(&s.code[whole.end()..])
                    .find(|c| &c[1] == name.as_str())
                    .and_then(|c| c.get(0));
                if let Some(used) = used {
                    hits.push(Hit::new("TENON-POISON-03", whole.end() + used.start()));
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

fn network(s: &Source, hits: &mut Vec<Hit>) {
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
        && !AUTH_EVIDENCE.is_match(&s.nc)
    {
        hits.push(Hit::new("TENON-AUTH-01", m.start()));
    }

    for m in BIND_ALL.find_iter(&s.nc) {
        if BIND_CONTEXT.is_match(line_of(&s.code, m.start())) {
            hits.push(Hit::new("TENON-AUTH-02", m.start()).fix("0.0.0.0", "127.0.0.1"));
        }
    }

    for m in HTTP_URL.find_iter(&s.nc) {
        if !is_local_url(m.as_str())
            && !is_namespace_url(m.as_str())
            && URL_CONTEXT.is_match(line_of(&s.code, m.start()))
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
        .and_then(|a| s.split_args(a).first().cloned())
        .is_some_and(|first| s.is_dynamic(first))
}

fn evaluation(s: &Source, hits: &mut Vec<Hit>) {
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
            hits.push(Hit::new("TENON-EXEC-01", m.start()));
        }
    }
}

fn shell(s: &Source, hits: &mut Vec<Hit>) {
    let hit = |offset| Hit::new("TENON-EXEC-02", offset);
    match s.lang {
        Lang::Js => {
            if !CHILD_PROCESS.is_match(&s.nc) {
                return;
            }
            for m in JS_SHELL.find_iter(&s.code) {
                // `pattern.exec(line)` is a regular expression, not a shell.
                if s.byte_before(m.start()) == b'.' {
                    let receiver = s.code[..m.start() - 1]
                        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .next()
                        .unwrap_or("");
                    if !["child_process", "childProcess", "cp"].contains(&receiver) {
                        continue;
                    }
                }
                if !s.ends_with_before(m.start(), "function") && dynamic_first_arg(s, m.start()) {
                    hits.push(hit(m.start()));
                }
            }
            for m in JS_SPAWN.find_iter(&s.code) {
                let Some(args) = s.args(m.start()) else {
                    continue;
                };
                let parts = s.split_args(args.clone());
                if SHELL_TRUE.is_match(&s.code[args])
                    && parts.iter().take(2).any(|p| {
                        s.is_dynamic(p.clone()) && !s.code[p.clone()].trim_start().starts_with('{')
                    })
                {
                    hits.push(hit(m.start()));
                }
            }
        }
        Lang::Python => {
            for m in PY_SYSTEM.find_iter(&s.code) {
                if dynamic_first_arg(s, m.start()) {
                    hits.push(hit(m.start()));
                }
            }
            for m in PY_SUBPROCESS.find_iter(&s.code) {
                let with_shell = s
                    .args(m.start())
                    .is_some_and(|a| PY_SHELL_TRUE.is_match(&s.code[a]));
                if with_shell && dynamic_first_arg(s, m.start()) {
                    hits.push(hit(m.start()));
                }
            }
        }
        Lang::Go => {
            for m in s.code_matches(&GO_COMMAND) {
                let Some(args) = s.args(m.start()) else {
                    continue;
                };
                if let Some(shell) = GO_SHELL.find(&s.nc[args.clone()])
                    && s.is_dynamic(args.start + shell.end()..args.end)
                {
                    hits.push(hit(m.start()));
                }
            }
        }
        Lang::Rust => {
            for m in s.code_matches(&RS_SHELL) {
                if dynamic_first_arg(s, m.end()) {
                    hits.push(hit(m.start()));
                }
            }
        }
    }
}

fn file_paths(s: &Source, hits: &mut Vec<Hit>) {
    if CONTAINMENT.is_match(&s.code) {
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
        path_call(s, m.start(), hits);
    }
    // `readFile(x)` imported by name from `fs`.
    if s.lang == Lang::Js && FS_IMPORT.is_match(&s.nc) {
        for m in JS_BARE_FS.find_iter(&s.code) {
            if s.byte_before(m.start()) != b'.' && !s.ends_with_before(m.start(), "function") {
                path_call(s, m.start(), hits);
            }
        }
    }
}

/// Flags a filesystem call whose path looks like it came from the caller.
fn path_call(s: &Source, offset: usize, hits: &mut Vec<Hit>) {
    let Some(first) = s
        .args(offset)
        .and_then(|a| s.split_args(a).first().cloned())
    else {
        return;
    };
    let from_input = s.identifiers(first).into_iter().any(|name| {
        let end = name.as_ptr() as usize - s.code.as_ptr() as usize + name.len();
        let next = s.code[end..].trim_start().bytes().next();
        // Constants, `__dirname`, function names and the `path`/`os` modules
        // are chosen by the author, not by whoever calls the tool.
        let fixed = !name.bytes().any(|b| b.is_ascii_lowercase())
            || name.starts_with("__")
            || next == Some(b'(')
            || (matches!(name, "path" | "os") && next == Some(b'.'));
        !fixed && PATH_NAME.is_match(name)
    });
    if from_input {
        hits.push(Hit::new("TENON-EXEC-03", offset));
    }
}

fn read_only_sql(s: &Source, hits: &mut Vec<Hit>) {
    if SQL_ENFORCED.is_match(&s.nc) || SQL_ENFORCED_FLAG.is_match(&s.code) {
        return;
    }
    for m in s.code_matches(&PREFIX_GUARD) {
        hits.push(Hit::new("TENON-EXEC-04", m.start()));
    }
    if !READ_ONLY_CLAIM.is_match(&s.nc) {
        return;
    }
    for m in SQL_CALL.find_iter(&s.code) {
        let Some(args) = s.args(m.start()) else {
            continue;
        };
        // A second argument means bound parameters.
        let parts: Vec<Range<usize>> = s.split_args(args);
        if let [only] = parts.as_slice()
            && s.identifiers(only.clone())
                .iter()
                .any(|n| SQL_NAME.is_match(n))
        {
            hits.push(Hit::new("TENON-EXEC-04", m.start()));
        }
    }
}

fn execution(s: &Source, hits: &mut Vec<Hit>) {
    evaluation(s, hits);
    shell(s, hits);
    if !s.mcp {
        return;
    }
    file_paths(s, hits);
    read_only_sql(s, hits);
    for m in PASSTHROUGH.find_iter(&s.code) {
        hits.push(Hit::new("TENON-SCHEMA-01", m.start()).fix(".passthrough()", ".strict()"));
    }
    for m in s.code_matches(&ADDITIONAL) {
        hits.push(Hit::new("TENON-SCHEMA-01", m.start()).fix("true", "false"));
    }
    if s.lang == Lang::Python {
        for m in s.code_matches(&PY_EXTRA) {
            hits.push(Hit::new("TENON-SCHEMA-01", m.start()).fix("allow", "forbid"));
        }
    }
}

/// The statement around a call: from the previous statement boundary to the
/// end of its arguments.
fn statement<'s>(s: &'s Source, offset: usize, args: &Range<usize>) -> &'s str {
    let start = s.code[..offset]
        .rfind([';', '{', '}', '\n'])
        .map_or(0, |i| i + 1);
    &s.nc[start..args.end]
}

fn data_and_agents(s: &Source, hits: &mut Vec<Hit>) {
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
        if (!generic || VECTOR_ARGS.is_match(&s.nc[args.clone()]))
            && !TENANT.is_match(statement(s, m.start(), &args))
        {
            hits.push(Hit::new("TENON-DATA-01", m.start()));
        }
    }

    if !AUTH_EVIDENCE.is_match(&s.nc) {
        for m in AGENT_URL.find_iter(&s.nc) {
            if REQUEST_CONTEXT.is_match(line_of(&s.code, m.start())) {
                hits.push(Hit::new("TENON-AGENT-01", m.start()));
            }
        }
    }

    for m in FOREVER.find_iter(&s.code) {
        let body = loop_body(s, m.start(), m.end());
        if LLM_CALL.is_match(body) && !LOOP_BOUND.is_match(body) {
            hits.push(Hit::new("TENON-GUARD-03", m.start()));
        }
    }
}

/// The code inside the loop whose header ends at `end`.
fn loop_body<'s>(s: &'s Source, start: usize, end: usize) -> &'s str {
    if s.lang != Lang::Python {
        let open = s.code[end..].find('{').map_or(s.code.len(), |i| end + i);
        return &s.code[open..s.closing(open, b'{', b'}')];
    }
    let line_start = s.code[..start].rfind('\n').map_or(0, |i| i + 1);
    let indent = start - line_start;
    let mut stop = end;
    for line in s.code[end..].split_inclusive('\n') {
        let text = line.trim_start();
        if stop > end && !text.is_empty() && line.len() - text.len() <= indent {
            break;
        }
        stop += line.len();
    }
    &s.code[end..stop]
}
