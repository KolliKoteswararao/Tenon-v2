//! Scan pipeline: choose files, run rules, assemble the report.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use tenon_protocol::lock::{McpLock, ServerPin, ToolsStatus};
use tenon_protocol::sanitize::strip_hidden;

use crate::detect::{self, Hit};
use crate::finding::{Finding, HumanSummary};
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
    (fixed != line && secrets::redact(line) == line).then(|| {
        format!("--- a/{path}\n+++ b/{path}\n@@ -{number},1 +{number},1 @@\n-{line}\n+{fixed}\n")
    })
}

fn finding(path: &str, lines: &Lines, hit: &Hit) -> Option<Finding> {
    let rule = rules::rule(hit.rule)?;
    let number = lines.line(hit.offset);
    let line = lines.text(number);
    let diff = hit
        .fix
        .as_ref()
        .and_then(|(from, to)| patch(path, number, line, from, to));
    Some(Finding {
        rule_id: rule.id,
        severity: rule.severity,
        owasp_ids: rule.owasp.to_vec(),
        title: rule.title,
        file: path.to_string(),
        line: number,
        column: lines.column(hit.offset),
        snippet: secrets::redact(line.trim())
            .chars()
            .take(MAX_SNIPPET_CHARS)
            .collect(),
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

fn scan_file(file: &SourceFile, out: &mut Collected) {
    let (path, raw) = (file.path.as_str(), file.content.as_str());
    let lines = Lines::new(raw);
    let mut hits: Vec<Hit> = secrets::tokens(raw)
        .into_iter()
        .map(|at| Hit::new("TENON-SECRET-01", at))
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
        let config = config::scan(path, raw);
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
    hits.extend(
        secrets::assignments(&visible)
            .into_iter()
            .map(|range| Hit::new("TENON-SECRET-02", range.start)),
    );
    out.urls
        .extend(URL.find_iter(&visible).map(|m| m.as_str().to_string()));

    let mut found: Vec<Finding> = hits
        .iter()
        .filter_map(|hit| finding(path, &lines, hit))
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

    let mut collected = Collected::default();
    let (mut scanned, mut skipped) = (0, 0);
    for file in ordered {
        if paths::is_non_production(&file.path) {
            skipped += 1;
        } else if file.content.len() > MAX_FILE_BYTES {
            collected
                .warnings
                .push(format!("{}: larger than 1 MB, not scanned", file.path));
        } else {
            scanned += 1;
            scan_file(file, &mut collected);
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
        findings.extend(finding(&actor.file, &Lines::new(&file.content), &hit));
    }

    findings.sort_by(|a, b| {
        (&a.file, a.line, a.rule_id, a.column).cmp(&(&b.file, b.line, b.rule_id, b.column))
    });
    findings.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.rule_id == b.rule_id);
    tools.sort_by(|a, b| (&a.name, &a.file, a.line).cmp(&(&b.name, &b.file, b.line)));

    let (lock, lock_hash) = lock_of(&definitions, servers, &mut warnings);
    let (score, grade) = score(&findings);
    Ok(ScanReport {
        matrix: owasp::matrix(&findings),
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
                    Err(_) => continue,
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
