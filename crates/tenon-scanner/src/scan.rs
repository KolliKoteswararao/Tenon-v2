//! Scan pipeline: choose files, run rules, assemble the report.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use tenon_protocol::lock::{McpLock, ServerPin, ToolsStatus};
use tenon_protocol::sanitize::strip_hidden;

use crate::detect::{self, Hit};
use crate::finding::{Finding, HumanSummary, Severity};
use crate::graph::{self, Actor, Graph, NodeKind};
use crate::owasp::{self, Matrix};
use crate::source::Source;
use crate::tools::{self, Tool};
use crate::{config, paths, policy, rules, sarif, secrets};

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("no production source or configuration files to scan")]
    NothingToScan,
    #[error("could not read {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
}

#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Relative to the scan root, `/` separated.
    pub path: String,
    pub content: String,
}

impl SourceFile {
    pub fn new(path: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            path: path.into().replace('\\', "/"),
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub score: u32,
    pub grade: String,
    #[serde(rename = "owasp_matrix")]
    pub matrix: Matrix,
    pub graph: Graph,
    pub tools: Vec<Tool>,
    /// Present when the repository holds tool definitions or server configs.
    /// `lock_hash` is set only when tools are pinned.
    pub lock: Option<McpLock>,
    pub lock_hash: Option<String>,
    pub policy_toml: String,
    /// Some eligible file was not scanned, so the grade does not cover it all.
    pub partial: bool,
    pub files_scanned: usize,
    pub files_skipped_non_production: usize,
    pub warnings: Vec<String>,
}

impl ScanReport {
    pub fn to_sarif(&self) -> Value {
        sarif::to_sarif(&self.findings)
    }
}

/// Files larger than this are generated or vendored, not reviewed code.
const MAX_FILE_BYTES: usize = 1_000_000;
const MAX_SNIPPET_CHARS: usize = 200;
/// Stands for a file that could not be read as text.
const NOT_UTF8: &str = "\0tenon:not-utf8";
/// One rule can cost a repository at most this many points.
const MAX_DEDUCTION_PER_RULE: u32 = 20;

static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"https?://[^\s"'`<>)\\]+"#).expect("static regex"));

/// Byte offsets of line starts, to turn an offset into a line.
struct Lines<'a> {
    raw: &'a str,
    starts: Vec<usize>,
}

impl<'a> Lines<'a> {
    fn new(raw: &'a str) -> Self {
        let mut starts = vec![0];
        starts.extend(raw.match_indices('\n').map(|(i, _)| i + 1));
        Self { raw, starts }
    }

    fn line(&self, offset: usize) -> usize {
        self.starts.partition_point(|&s| s <= offset)
    }

    fn text(&self, line: usize) -> &'a str {
        let start = self.starts[line - 1];
        let end = self.starts.get(line).copied().unwrap_or(self.raw.len());
        self.raw[start..end].trim_end_matches(['\n', '\r'])
    }

    fn column(&self, offset: usize) -> usize {
        let start = self.starts[self.line(offset) - 1];
        self.raw
            .get(start..offset)
            .map_or(1, |s| s.chars().count() + 1)
    }
}

/// A unified diff for a one-line replacement. Refused when the line holds a
/// credential, because a patch cannot be redacted and still apply.
fn patch(path: &str, number: usize, line: &str, from: &str, to: &str) -> Option<String> {
    let fixed = line.replacen(from, to, 1);
    (fixed != line && secrets::redact_snippet(line) == line).then(|| {
        format!("--- a/{path}\n+++ b/{path}\n@@ -{number},1 +{number},1 @@\n-{line}\n+{fixed}\n")
    })
}

/// Longer lines are minified: no patch is offered, and the snippet is taken
/// around the match.
const MAX_PATCH_LINE: usize = 2000;

/// Each line is redacted once, however many findings it holds.
#[derive(Default)]
struct Redacted(HashMap<usize, String>);

fn finding(path: &str, lines: &Lines, hit: &Hit, redacted: &mut Redacted) -> Option<Finding> {
    let rule = rules::rule(hit.rule)?;
    let number = lines.line(hit.offset);
    let line = lines.text(number);
    let diff = hit
        .fix
        .as_ref()
        .filter(|_| line.len() <= MAX_PATCH_LINE)
        .and_then(|(from, to)| patch(path, number, line, from, to));
    // The whole line is redacted before any of it is cut away, so a cut can
    // never leave part of a credential unrecognised.
    let clean = redacted
        .0
        .entry(number)
        .or_insert_with(|| secrets::redact_snippet(line.trim()));
    let mut from = if line.len() <= MAX_PATCH_LINE {
        0
    } else {
        (hit.offset - lines.starts[number - 1])
            .saturating_sub(MAX_SNIPPET_CHARS / 2)
            .min(clean.len().saturating_sub(MAX_SNIPPET_CHARS))
    };
    while !clean.is_char_boundary(from) {
        from -= 1;
    }
    Some(Finding {
        rule_id: rule.id,
        severity: hit.severity.unwrap_or(rule.severity),
        owasp_ids: rule.owasp.to_vec(),
        title: rule.title,
        file: path.to_string(),
        line: number,
        column: lines.column(hit.offset),
        snippet: clean[from..].chars().take(MAX_SNIPPET_CHARS).collect(),
        human_summary: HumanSummary {
            what_happened: rule.what.to_string(),
            at_stake: rule.stake.to_string(),
            how_tenon_stops: rule.stops.to_string(),
        },
        exploit_chain: rule.chain.iter().map(ToString::to_string).collect(),
        unified_diff: diff,
    })
}

/// Everything collected across files before the report is assembled.
#[derive(Default)]
struct Collected {
    findings: Vec<Finding>,
    tools: Vec<Tool>,
    actors: Vec<Actor>,
    definitions: Vec<Value>,
    /// Config path, server name and how it is launched.
    servers: Vec<(String, String, ServerPin)>,
    urls: Vec<String>,
    warnings: Vec<String>,
}

fn invisible_text(lines: &Lines) -> Vec<Hit> {
    (1..=lines.starts.len())
        .filter_map(|number| {
            let text = lines.text(number);
            // A byte order mark at the very start is an encoding detail.
            let text = if number == 1 {
                text.trim_start_matches('\u{FEFF}')
            } else {
                text
            };
            (strip_hidden(text).1 > 0)
                .then(|| Hit::new("TENON-POISON-01", lines.starts[number - 1]))
        })
        .collect()
}

fn scan_file(file: &SourceFile, workspaces: &config::Workspaces, out: &mut Collected) {
    let (path, raw) = (file.path.as_str(), file.content.as_str());
    let lines = Lines::new(raw);
    let mut hits: Vec<Hit> = secrets::tokens(raw)
        .into_iter()
        .map(|(rule, at)| Hit::new(rule, at))
        .collect();

    // The view in which comments cannot match.
    let visible;
    if let Some(lang) = paths::lang_of(path) {
        let source = Source::new(path, lang, raw);
        hits.extend(detect::detect(&source));
        if source.mcp {
            hits.extend(invisible_text(&lines));
        }
        for tool in tools::declared(&source, &|offset| lines.line(offset)) {
            out.actors.push(Actor {
                name: tool.name.clone(),
                kind: NodeKind::Tool,
                file: tool.file.clone(),
                line: tool.line,
                offset: lines.starts[tool.line - 1],
                classes: tool.classes.clone(),
            });
            out.tools.push(tool);
        }
        visible = source.nc;
    } else if paths::is_instruction_file(path) {
        hits.extend(invisible_text(&lines));
        visible = raw.to_string();
    } else {
        let config = config::scan(path, raw, workspaces);
        if !config.definitions.is_empty() || !config.actors.is_empty() {
            hits.extend(invisible_text(&lines));
        }
        for actor in &config.actors {
            if actor.kind == NodeKind::Tool {
                out.tools.push(Tool {
                    name: actor.name.clone(),
                    file: actor.file.clone(),
                    line: actor.line,
                    classes: actor.classes.clone(),
                });
            }
        }
        hits.extend(config.hits);
        out.actors.extend(config.actors);
        out.definitions.extend(config.definitions);
        out.servers.extend(
            config
                .servers
                .into_iter()
                .map(|(name, pin)| (path.to_string(), name, pin)),
        );
        out.urls.extend(config.urls);
        out.warnings.extend(config.warnings);
        visible = raw.to_string();
    }

    hits.extend(
        secrets::private_keys(&visible)
            .into_iter()
            .map(|at| Hit::new("TENON-SECRET-01", at)),
    );
    let mut assigned = secrets::assignments(&visible);
    if paths::is_unquoted_config(path) {
        assigned.extend(secrets::unquoted_assignments(&visible));
    }
    hits.extend(
        assigned
            .into_iter()
            .map(|range| Hit::new("TENON-SECRET-02", range.start)),
    );
    out.urls
        .extend(URL.find_iter(&visible).map(|m| m.as_str().to_string()));

    // One finding per rule and line, the most serious and then the first. Done
    // before building them, so a line full of matches costs one.
    let mut first: BTreeMap<(&str, usize), (Severity, usize, &Hit)> = BTreeMap::new();
    for hit in &hits {
        let Some(rule) = rules::rule(hit.rule) else {
            continue;
        };
        let rank = (hit.severity.unwrap_or(rule.severity), hit.offset);
        let kept = first
            .entry((hit.rule, lines.line(hit.offset)))
            .or_insert((rank.0, rank.1, hit));
        if rank < (kept.0, kept.1) {
            *kept = (rank.0, rank.1, hit);
        }
    }
    let mut redacted = Redacted::default();
    let mut found: Vec<Finding> = first
        .values()
        .filter_map(|(_, _, hit)| finding(path, &lines, hit, &mut redacted))
        .collect();
    // A provider key is also a secret assignment; report it once.
    let keys: BTreeSet<usize> = found
        .iter()
        .filter(|f| f.rule_id == "TENON-SECRET-01")
        .map(|f| f.line)
        .collect();
    found.retain(|f| f.rule_id != "TENON-SECRET-02" || !keys.contains(&f.line));
    out.findings.extend(found);
}

fn score(findings: &[Finding]) -> (u32, &'static str) {
    let mut deductions: BTreeMap<&str, u32> = BTreeMap::new();
    for f in findings {
        let total = deductions.entry(f.rule_id).or_default();
        *total = (*total + f.severity.deduction()).min(MAX_DEDUCTION_PER_RULE);
    }
    let score = 100u32.saturating_sub(deductions.values().sum());
    // A repository that can be exploited never earns a good grade, however
    // little else is wrong with it.
    let critical = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let score = match critical {
        0 => score,
        1 => score.min(69),
        _ => score.min(59),
    };
    let grade = match score {
        97.. => "A+",
        90.. => "A",
        80.. => "B",
        70.. => "C",
        60.. => "D",
        _ => "F",
    };
    (score, grade)
}

/// Pins exact tool definitions where the repository has them, and the
/// configured servers. Without definitions the tools are left pending: a hash
/// is never guessed.
fn lock_of(
    definitions: &[Value],
    servers: Vec<(String, String, ServerPin)>,
    warnings: &mut Vec<String>,
) -> (Option<McpLock>, Option<String>) {
    if definitions.is_empty() && servers.is_empty() {
        return (None, None);
    }
    let mut lock = match McpLock::from_tools(definitions) {
        Ok(lock) => lock,
        Err(error) => {
            warnings.push(format!("no lockfile generated: {error}"));
            return (None, None);
        }
    };
    for (path, name, pin) in servers {
        // Two configs may define one name differently; keep both.
        let clashes = lock.servers.get(&name).is_some_and(|known| *known != pin);
        let key = if clashes {
            format!("{name} ({path})")
        } else {
            name
        };
        lock.servers.insert(key, pin);
    }
    if definitions.is_empty() {
        lock.tools_status = Some(ToolsStatus::PendingLiveCapture);
        return (Some(lock), None);
    }
    let hash = lock.lock_hash().ok();
    (Some(lock), hash)
}

/// Scans files already in memory. Output depends only on the input.
pub fn scan_files(files: &[SourceFile]) -> Result<ScanReport, ScanError> {
    let mut ordered: Vec<&SourceFile> = files
        .iter()
        .filter(|f| !paths::is_dependency(&f.path) && paths::is_scannable(&f.path))
        .collect();
    ordered.sort_by(|a, b| a.path.cmp(&b.path));

    let workspaces = config::Workspaces::read(
        ordered
            .iter()
            .filter(|f| paths::file_name(&f.path) == "package.json")
            .map(|f| (f.path.as_str(), f.content.as_str())),
    );
    let mut collected = Collected::default();
    let (mut scanned, mut skipped) = (0, 0);
    let mut partial = false;
    for file in ordered {
        if paths::is_non_production(&file.path) {
            skipped += 1;
        } else if file.content == NOT_UTF8 {
            partial = true;
            collected
                .warnings
                .push(format!("{}: not UTF-8 text, not scanned", file.path));
        } else if file.content.len() > MAX_FILE_BYTES {
            partial = true;
            collected
                .warnings
                .push(format!("{}: larger than 1 MB, not scanned", file.path));
        } else {
            scanned += 1;
            scan_file(file, &workspaces, &mut collected);
        }
    }
    if scanned == 0 {
        return Err(ScanError::NothingToScan);
    }

    let Collected {
        mut findings,
        mut tools,
        actors,
        definitions,
        servers,
        urls,
        mut warnings,
    } = collected;

    let (graph, way_out) = graph::build(&actors);
    if let Some(actor) = way_out
        && let Some(file) = files.iter().find(|f| f.path == actor.file)
    {
        let hit = Hit::new("TENON-GRAPH-01", actor.offset);
        let lines = Lines::new(&file.content);
        findings.extend(finding(&actor.file, &lines, &hit, &mut Redacted::default()));
    }

    findings.sort_by(|a, b| {
        (&a.file, a.line, a.rule_id, a.severity, a.column)
            .cmp(&(&b.file, b.line, b.rule_id, b.severity, b.column))
    });
    findings.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.rule_id == b.rule_id);
    tools.sort_by(|a, b| (&a.name, &a.file, a.line).cmp(&(&b.name, &b.file, b.line)));

    let (lock, lock_hash) = lock_of(&definitions, servers, &mut warnings);
    let (score, grade) = score(&findings);
    Ok(ScanReport {
        matrix: owasp::matrix(&findings),
        partial,
        policy_toml: policy::generate(&tools, &urls),
        findings,
        score,
        grade: grade.to_string(),
        graph,
        tools,
        lock,
        lock_hash,
        files_scanned: scanned,
        files_skipped_non_production: skipped,
        warnings,
    })
}

fn collect(root: &Path, dir: &Path, files: &mut Vec<SourceFile>) -> Result<(), ScanError> {
    let failed = |path: &Path, source| ScanError::Io {
        path: path.display().to_string(),
        source,
    };
    for entry in std::fs::read_dir(dir).map_err(|e| failed(dir, e))? {
        let entry = entry.map_err(|e| failed(dir, e))?;
        let path = entry.path();
        // Links are not followed, so a repository cannot point outside itself.
        let kind = entry.file_type().map_err(|e| failed(&path, e))?;
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if kind.is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !paths::DEPENDENCY_DIRS.contains(&name.as_str()) {
                collect(root, &path, files)?;
            }
        } else if kind.is_file() && paths::is_scannable(&relative) {
            let size = entry.metadata().map_err(|e| failed(&path, e))?.len();
            // Non-production and oversized files are counted, never read.
            let content = if paths::is_non_production(&relative) {
                String::new()
            } else if size > MAX_FILE_BYTES as u64 {
                " ".repeat(MAX_FILE_BYTES + 1)
            } else {
                let bytes = std::fs::read(&path).map_err(|e| failed(&path, e))?;
                match String::from_utf8(bytes) {
                    Ok(text) => text,
                    Err(_) => NOT_UTF8.to_string(),
                }
            };
            files.push(SourceFile::new(relative, content));
        }
    }
    Ok(())
}

pub fn scan_dir(root: &Path) -> Result<ScanReport, ScanError> {
    let mut files = Vec::new();
    collect(root, root, &mut files)?;
    scan_files(&files)
}
