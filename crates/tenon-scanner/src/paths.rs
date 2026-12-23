//! Which files are scanned. Paths are relative to the scan root and use `/`.

use crate::lex::Lang;

/// Folders that hold other people's code or build output.
pub const DEPENDENCY_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".venv",
    "venv",
    "site-packages",
];

const NON_PRODUCTION_DIRS: &[&str] = &[
    "tests",
    "__tests__",
    "test",
    "fixtures",
    "examples",
    "docs",
    "eval",
    "evals",
    "cases",
    "benchmarks",
];

fn split(path: &str) -> (Vec<&str>, &str) {
    let mut parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts.pop().unwrap_or("");
    (parts, name)
}

pub fn file_name(path: &str) -> &str {
    split(path).1
}

pub fn is_dependency(path: &str) -> bool {
    split(path).0.iter().any(|d| DEPENDENCY_DIRS.contains(d))
}

/// Tests, fixtures, examples, docs and eval harnesses never affect the score.
pub fn is_non_production(path: &str) -> bool {
    let (dirs, name) = split(path);
    let name = name.to_ascii_lowercase();
    dirs.iter().any(|dir| {
        let dir = dir.to_ascii_lowercase();
        NON_PRODUCTION_DIRS.contains(&dir.as_str()) || dir.ends_with("-eval")
    }) || name.contains(".test.")
        || name.contains(".spec.")
        || name == "check.cjs"
        || name == "conftest.py"
        || name.ends_with("_test.go")
        || (name.starts_with("test_") && name.ends_with(".py"))
}

pub fn lang_of(path: &str) -> Option<Lang> {
    let (_, extension) = file_name(path).rsplit_once('.')?;
    match extension.to_ascii_lowercase().as_str() {
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "cts" => Some(Lang::Js),
        "py" => Some(Lang::Python),
        "go" => Some(Lang::Go),
        "rs" => Some(Lang::Rust),
        _ => None,
    }
}

/// Whether JSX may appear: not in `.ts`, where `<T>x` is a type assertion.
pub fn may_hold_jsx(path: &str) -> bool {
    file_name(path)
        .rsplit_once('.')
        .is_some_and(|(_, extension)| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "tsx" | "jsx" | "js" | "mjs" | "cjs"
            )
        })
}

/// Markdown and rule files that an agent reads as instructions.
pub fn is_instruction_file(path: &str) -> bool {
    let name = file_name(path);
    matches!(
        name,
        "CLAUDE.md" | "AGENTS.md" | "GEMINI.md" | ".cursorrules"
    ) || ((path.starts_with(".claude/") || path.starts_with(".cursor/"))
        && (name.ends_with(".md") || name.ends_with(".mdc")))
}

/// Formats in which a value needs no quotes.
pub fn is_unquoted_config(path: &str) -> bool {
    let name = file_name(path).to_ascii_lowercase();
    name == ".env" || name.starts_with(".env.") || name.ends_with(".yaml") || name.ends_with(".yml")
}

/// Non-source files worth reading: configuration, manifests and scripts.
pub fn is_text_config(path: &str) -> bool {
    let name = file_name(path).to_ascii_lowercase();
    // Lockfiles are machine-written lists of hashes: noise for every rule.
    if matches!(
        name.as_str(),
        "package-lock.json" | "pnpm-lock.yaml" | "mcp-lock.json" | "composer.lock"
    ) {
        return false;
    }
    let env = name == ".env" || (name.starts_with(".env.") && !name.ends_with(".example"));
    env || name.starts_with("dockerfile")
        || [".json", ".yaml", ".yml", ".toml", ".sh", ".ps1"]
            .iter()
            .any(|e| name.ends_with(e))
}

pub fn is_scannable(path: &str) -> bool {
    lang_of(path).is_some() || is_text_config(path) || is_instruction_file(path)
}
