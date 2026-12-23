//! Path sandbox. A path is judged by where the filesystem would really put it:
//! the nearest existing ancestor is canonicalised and the rest, which does not
//! exist yet, is appended as written.

use std::path::{Component, Path, PathBuf};

/// `.tenon` holds the gateway's own keys and receipts.
pub const DEFAULT_DENY: &[&str] = &[
    ".env",
    ".ssh",
    ".aws",
    ".bashrc",
    ".zshrc",
    ".git/hooks",
    ".tenon",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathViolation {
    #[error("path `{0}` contains `..`")]
    Traversal(String),
    #[error("path `{0}` is a protected location")]
    Sensitive(String),
    #[error("path `{0}` cannot be resolved safely")]
    Unresolvable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub path: PathBuf,
    pub inside_workspace: bool,
}

#[derive(Debug, Clone)]
pub struct Sandbox {
    root: PathBuf,
    deny: Vec<Vec<String>>,
}

/// Removes the `\\?\` prefix Windows canonicalisation adds.
fn plain(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => path,
    }
}

/// The name the filesystem would act on. Windows ignores trailing dots and
/// spaces and treats `name:stream` as `name`; macOS and Windows ignore case.
fn normal_name(part: &str) -> String {
    let part = if cfg!(windows) {
        let part = part.split(':').next().unwrap_or(part);
        part.trim_end_matches(['.', ' '])
    } else {
        part
    };
    part.to_lowercase()
}

fn names(path: &str) -> Vec<String> {
    path.split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != ".")
        .map(normal_name)
        .collect()
}

fn matches_name(pattern: &str, name: &str) -> bool {
    name == pattern
        || (pattern == ".env" && name.starts_with(".env.") && !name.ends_with(".example"))
}

impl Sandbox {
    /// `root` must exist. `deny` entries are file or folder names, or
    /// `/`-separated runs of them.
    pub fn new(root: &Path, deny: &[String]) -> std::io::Result<Self> {
        let mut all: Vec<Vec<String>> = DEFAULT_DENY.iter().map(|d| names(d)).collect();
        // Policy can add protected names, never remove the built-in ones.
        all.extend(deny.iter().map(|d| names(d)).filter(|d| !d.is_empty()));
        Ok(Self {
            root: plain(root.canonicalize()?),
            deny: all,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn is_sensitive(&self, parts: &[String]) -> bool {
        self.deny.iter().any(|pattern| {
            parts.windows(pattern.len()).any(|window| {
                window
                    .iter()
                    .zip(pattern)
                    .all(|(name, p)| matches_name(p, name))
            })
        })
    }

    /// Checks a path argument. `raw` may be relative, `~`-prefixed or a
    /// `file://` URL.
    pub fn check(&self, raw: &str) -> Result<Resolved, PathViolation> {
        let unresolvable = || PathViolation::Unresolvable(raw.to_string());
        if raw.contains('\0') {
            return Err(unresolvable());
        }
        // A server may treat either separator as one, whatever the platform.
        // Checked on the raw text first: URL parsing would resolve `..` away.
        let climbs = |text: &str| {
            text.split(['/', '\\'])
                .any(|p| p == ".." || p.eq_ignore_ascii_case("%2e%2e"))
        };
        if climbs(raw) {
            return Err(PathViolation::Traversal(raw.to_string()));
        }
        let decoded = if raw.starts_with("file:") {
            url::Url::parse(raw)
                .ok()
                .and_then(|u| u.to_file_path().ok())
                .ok_or_else(unresolvable)?
                .to_string_lossy()
                .into_owned()
        } else {
            raw.to_string()
        };
        if climbs(&decoded) {
            return Err(PathViolation::Traversal(raw.to_string()));
        }
        if self.is_sensitive(&names(&decoded)) {
            return Err(PathViolation::Sensitive(raw.to_string()));
        }

        let home = || {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from)
        };
        let path = match decoded.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => home()
                .ok_or_else(unresolvable)?
                .join(rest.trim_start_matches(['/', '\\'])),
            _ => self.root.join(&decoded),
        };

        let mut existing = path.as_path();
        let mut rest = Vec::new();
        // `symlink_metadata` sees a dangling link, which must not be skipped
        // over as if it were a file still to be created.
        while existing.symlink_metadata().is_err() {
            rest.push(existing.file_name().ok_or_else(unresolvable)?);
            existing = existing.parent().ok_or_else(unresolvable)?;
        }
        let mut resolved = plain(existing.canonicalize().map_err(|_| unresolvable())?);
        resolved.extend(rest.into_iter().rev());

        // Again, now that links and short names are expanded.
        let parts: Vec<String> = resolved
            .components()
            .filter_map(|c| match c {
                Component::Normal(part) => Some(normal_name(&part.to_string_lossy())),
                _ => None,
            })
            .collect();
        if self.is_sensitive(&parts) {
            return Err(PathViolation::Sensitive(raw.to_string()));
        }
        Ok(Resolved {
            inside_workspace: within(&resolved, &self.root),
            path: resolved,
        })
    }
}

fn within(path: &Path, root: &Path) -> bool {
    if cfg!(windows) {
        let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
        lower(path).starts_with(lower(root))
    } else {
        path.starts_with(root)
    }
}
