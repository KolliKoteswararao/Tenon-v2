//! Path sandbox. A path is judged by where the filesystem would really put it:
//! the nearest existing ancestor is canonicalised and the rest, which does not
//! exist yet, is appended as written.

use std::path::{Component, Path, PathBuf};

use icu_normalizer::ComposingNormalizerBorrowed;
use tenon_protocol::sanitize::is_hidden;

/// `.tenon` holds the gateway's own keys and receipts.
pub const DEFAULT_DENY: &[&str] = &[
    ".env",
    ".ssh",
    ".aws",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    "profile.ps1",
    "microsoft.powershell_profile.ps1",
    ".npmrc",
    ".netrc",
    "_netrc",
    ".git-credentials",
    ".kube",
    ".docker",
    ".config/gcloud",
    ".git/hooks",
    ".tenon",
];

/// Files that decide what the gateway and the agent are allowed to do. They may
/// be read, never written: an agent that can edit them can switch this off.
pub const CONTROL_FILES: &[&str] = &[
    "tenon.toml",
    "mcp-lock.json",
    ".mcp.json",
    ".cursor",
    ".claude",
    ".git/config",
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathViolation {
    #[error("path `{0}` contains `..`")]
    Traversal(String),
    #[error("path `{0}` is a protected location")]
    Sensitive(String),
    #[error("path `{0}` cannot be resolved safely")]
    Unresolvable(String),
    #[error("path `{0}` names a network share or device")]
    Network(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub path: PathBuf,
    pub inside_workspace: bool,
    /// Under a folder `allow_read_roots` approves.
    pub inside_read_root: bool,
    /// One of [`CONTROL_FILES`].
    pub control: bool,
}

#[derive(Debug, Clone)]
pub struct Sandbox {
    root: PathBuf,
    deny: Vec<Vec<String>>,
    control: Vec<Vec<String>>,
    read_roots: Vec<PathBuf>,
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
    let folded = fold(part);
    if cfg!(windows) {
        let name = folded.split(':').next().unwrap_or(&folded);
        name.trim_end_matches(['.', ' ']).to_string()
    } else {
        folded
    }
}

/// Compatibility normalisation and case folding, so that `.\u{17f}sh` (which
/// APFS opens as `.ssh`) or a fullwidth spelling is judged as what it can name.
/// Upper then lower case folds letters that lowercasing alone leaves apart.
fn fold(part: &str) -> String {
    let nfkc = ComposingNormalizerBorrowed::new_nfkc();
    let visible: String = part.chars().filter(|c| !is_hidden(*c)).collect();
    let cased = nfkc.normalize(&visible).to_uppercase().to_lowercase();
    nfkc.normalize(&cased).into_owned()
}

/// `\\server\share`, `//server/share` and `\\.\device`. Merely looking one up
/// sends the user's credentials to the named host, so this is decided from the
/// text alone. `\\?\C:\` is a local drive, as Windows itself writes it.
fn is_network(path: &str) -> bool {
    let separator = |c: char| c == '/' || c == '\\';
    let mut chars = path.chars();
    if path.len() < 3
        || !chars.next().is_some_and(separator)
        || !chars.next().is_some_and(separator)
    {
        return false;
    }
    let verbatim_drive = path.strip_prefix(r"\\?\").is_some_and(|rest| {
        let mut rest = rest.chars();
        rest.next().is_some_and(|c| c.is_ascii_alphabetic()) && rest.next() == Some(':')
    });
    !verbatim_drive
}

/// Whether a `file:` URL names another machine, read from its text. A URL
/// parser folds extra slashes away, so `file:////host/share` comes out as the
/// local folder `/host/share` on Unix, while a server that reads it differently
/// opens the share.
fn file_url_is_network(raw: &str) -> bool {
    // URL parsers drop surrounding spaces and control characters, and tabs and
    // line breaks anywhere.
    let text: String = raw
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let text = text.to_ascii_lowercase();
    let Some(rest) = text.strip_prefix("file:") else {
        return false;
    };
    let rest = rest.replace("%2f", "/").replace("%5c", "\\");
    let after = rest.trim_start_matches(['/', '\\']);
    let leading = &rest[..rest.len() - after.len()];
    let after = after.replace('\\', "/");
    // `file://C:/x` is a drive, not a host.
    let drive =
        matches!(after.as_bytes(), [letter, b':' | b'|', ..] if letter.is_ascii_alphabetic());
    // Some readers take a run holding a backslash for the start of a share.
    if leading.len() >= 2 && leading.contains('\\') && !drive {
        return true;
    }
    let mut path = match leading.len() {
        // `file:x`, `file:/x` and `file:///x` are local.
        0 | 1 | 3 => after.as_str(),
        2 if drive => return false,
        2 => {
            let (host, path) = after.split_once('/').unwrap_or((after.as_str(), ""));
            if !matches!(host, "" | "localhost") {
                return true;
            }
            path
        }
        _ => return true,
    };
    // `.` segments are dropped, which can leave `//host` behind them.
    while let Some(shorter) = ["./", "%2e/"].iter().find_map(|d| path.strip_prefix(d)) {
        path = shorter;
    }
    path.starts_with('/')
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// `~` and `~/x` as a shell reads them.
fn expand_home(path: &str) -> Option<PathBuf> {
    match path.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
            home().map(|h| h.join(rest.trim_start_matches(['/', '\\'])))
        }
        _ => None,
    }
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
            control: CONTROL_FILES.iter().map(|c| names(c)).collect(),
            read_roots: Vec::new(),
        })
    }

    /// Folders outside the workspace that a tainted session may still read.
    /// One that cannot be resolved approves nothing.
    pub fn with_read_roots(mut self, roots: &[PathBuf]) -> Self {
        for root in roots {
            let text = root.to_string_lossy();
            let path = expand_home(&text).unwrap_or_else(|| root.clone());
            match (!is_network(&text)).then(|| path.canonicalize()) {
                Some(Ok(path)) => self.read_roots.push(plain(path)),
                _ => eprintln!("tenon: allow_read_roots: ignoring {text}"),
            }
        }
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn is_sensitive(&self, parts: &[String]) -> bool {
        contains(&self.deny, parts)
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
        if is_network(raw) || file_url_is_network(raw) {
            return Err(PathViolation::Network(raw.to_string()));
        }
        let decoded = if raw
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("file:"))
        {
            let url = url::Url::parse(raw).map_err(|_| unresolvable())?;
            if url
                .host_str()
                .is_some_and(|h| !h.is_empty() && h != "localhost")
            {
                return Err(PathViolation::Network(raw.to_string()));
            }
            url.to_file_path()
                .ok()
                .ok_or_else(unresolvable)?
                .to_string_lossy()
                .into_owned()
        } else {
            raw.to_string()
        };
        if climbs(&decoded) {
            return Err(PathViolation::Traversal(raw.to_string()));
        }
        if is_network(&decoded) {
            return Err(PathViolation::Network(raw.to_string()));
        }
        if self.is_sensitive(&names(&decoded)) {
            return Err(PathViolation::Sensitive(raw.to_string()));
        }

        let home_relative = expand_home(&decoded);
        // As written, for a relative path: `.claude` may itself be a link.
        let written_control = home_relative.is_none()
            && !Path::new(&decoded).has_root()
            && contains(&self.control, &names(&decoded));
        let path = home_relative.unwrap_or_else(|| self.root.join(&decoded));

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
        let inside_workspace = within(&resolved, &self.root);
        // Inside the workspace only its own folders count: a workspace can
        // itself live under `.claude/worktrees`.
        let skipped = if inside_workspace {
            self.root
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count()
        } else {
            0
        };
        Ok(Resolved {
            control: written_control || contains(&self.control, &parts[skipped..]),
            inside_read_root: self.read_roots.iter().any(|r| within(&resolved, r)),
            inside_workspace,
            path: resolved,
        })
    }
}

fn contains(patterns: &[Vec<String>], parts: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        parts.windows(pattern.len()).any(|window| {
            window
                .iter()
                .zip(pattern)
                .all(|(name, p)| matches_name(p, name))
        })
    })
}

fn within(path: &Path, root: &Path) -> bool {
    if cfg!(windows) {
        let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
        lower(path).starts_with(lower(root))
    } else {
        path.starts_with(root)
    }
}
