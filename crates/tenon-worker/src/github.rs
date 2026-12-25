//! Zero-clone fetching: one recursive tree listing, then only the files worth
//! scanning, a few at a time. Any failed download fails the whole fetch, so a
//! report never silently covers less than it says.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{StreamExt, TryStreamExt, stream};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, RETRY_AFTER};
use reqwest::{Response, StatusCode};
use serde::Deserialize;
use tenon_scanner::{SourceFile, paths};
use url::Url;

use crate::repo::RepoRef;

pub const MAX_FILES: usize = 150;
const CONCURRENCY: usize = 8;
/// The scanner does not read anything larger.
const MAX_FILE_BYTES: u64 = 1_000_000;
/// All the files of one scan together.
const MAX_SCAN_BYTES: u64 = 20 * 1_000_000;
const MAX_TREE_BYTES: u64 = 32 * 1_000_000;
const MAX_METADATA_BYTES: u64 = 1_000_000;

#[derive(Debug, thiserror::Error)]
pub enum GitHubError {
    #[error(
        "GitHub returned 404 for {0}: it does not exist, or it is private and GITHUB_TOKEN cannot read it"
    )]
    NotFound(String),
    /// The same answer from a public-only worker, which refuses private
    /// repositories on purpose and tells its callers nothing about its token.
    #[error("GitHub has nothing public at {0}")]
    NotPublic(String),
    #[error("GitHub rate limit reached (HTTP {status}): {message}. {advice}")]
    RateLimited {
        status: u16,
        message: String,
        reset_epoch_s: Option<u64>,
        advice: &'static str,
    },
    #[error("GitHub refused the request (HTTP {status}): {message}")]
    Refused { status: u16, message: String },
    #[error("could not reach GitHub: {0}")]
    Network(String),
}

impl GitHubError {
    /// The status to answer with: GitHub's own, where it sent one.
    pub fn status(&self) -> u16 {
        match self {
            Self::NotFound(_) | Self::NotPublic(_) => 404,
            Self::RateLimited { status, .. } | Self::Refused { status, .. } => *status,
            Self::Network(_) => 502,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound(_) | Self::NotPublic(_) => "github_not_found",
            Self::RateLimited { .. } => "github_rate_limited",
            Self::Refused { status: 401, .. } => "github_bad_token",
            Self::Refused { status: 403, .. } => "github_forbidden",
            Self::Refused { .. } => "github_error",
            Self::Network(_) => "github_unreachable",
        }
    }

    pub fn reset_epoch_s(&self) -> Option<u64> {
        match self {
            Self::RateLimited { reset_epoch_s, .. } => *reset_epoch_s,
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Progress {
    Listing,
    Downloading { done: usize, total: usize },
}

#[derive(Debug)]
pub struct Snapshot {
    pub files: Vec<SourceFile>,
    /// Every file in the repository, scannable or not.
    pub total_repo_files: usize,
    /// Production files the scanner could read, before the cap.
    pub eligible_files: usize,
    pub non_production_files: usize,
    pub oversized: Vec<String>,
    /// Eligible files that turned out not to be UTF-8 text.
    pub unreadable: Vec<String>,
    /// Eligible files left out by the file count or total size limit.
    pub capped: usize,
    /// GitHub cut its own listing short.
    pub tree_truncated: bool,
}

#[derive(Debug, Deserialize)]
struct Tree {
    tree: Vec<Entry>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Deserialize)]
struct Entry {
    path: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    mode: String,
    sha: String,
    #[serde(default)]
    size: u64,
}

/// Lower is fetched first.
fn tier(path: &str) -> u8 {
    let lower = path.to_ascii_lowercase();
    let name = paths::file_name(&lower);
    let agent_dir = lower
        .split('/')
        .rev()
        .skip(1)
        .any(|d| d == ".claude" || d == ".cursor");
    if agent_dir
        || (name.contains("mcp") && name.ends_with(".json"))
        || matches!(name, "tenon.toml" | "package.json" | "pyproject.toml")
    {
        1
    } else if ["mcp", "server", "tool", "hook", "agent"]
        .iter()
        .any(|word| lower.contains(word))
    {
        2
    } else {
        3
    }
}

enum Download {
    File(SourceFile),
    NotText(String),
    TooLarge(String),
}

/// The body, or `None` once it passes `limit`: a listing's sizes are not
/// taken on trust.
async fn read_capped(mut response: Response, limit: u64) -> Result<Option<Vec<u8>>, GitHubError> {
    let mut body = Vec::new();
    loop {
        let chunk = response
            .chunk()
            .await
            .map_err(|e| GitHubError::Network(e.without_url().to_string()))?;
        let Some(chunk) = chunk else {
            return Ok(Some(body));
        };
        if (body.len() + chunk.len()) as u64 > limit {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
}

fn header(headers: &HeaderMap, name: &str) -> Option<u64> {
    headers.get(name)?.to_str().ok()?.parse().ok()
}

pub struct GitHub {
    client: reqwest::Client,
    api: Url,
    raw: Url,
    token: Option<String>,
    public_only: bool,
}

impl GitHub {
    pub fn new(token: Option<String>) -> Result<Self, GitHubError> {
        Self::with_bases(
            "https://api.github.com",
            "https://raw.githubusercontent.com",
            token,
        )
    }

    pub fn with_bases(api: &str, raw: &str, token: Option<String>) -> Result<Self, GitHubError> {
        let network = |e: &dyn std::fmt::Display| GitHubError::Network(e.to_string());
        Ok(Self {
            client: reqwest::Client::builder()
                .user_agent("tenon-worker")
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| network(&e))?,
            api: Url::parse(api).map_err(|e| network(&e))?,
            raw: Url::parse(raw).map_err(|e| network(&e))?,
            token: token.filter(|t| !t.trim().is_empty()),
            public_only: false,
        })
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// With `on`, a repository is read only if GitHub calls it public, so the
    /// token may be spent for callers who must not see what else it can read.
    pub fn public_only(mut self, on: bool) -> Self {
        self.public_only = on;
        self
    }

    pub fn is_public_only(&self) -> bool {
        self.public_only
    }

    fn url<'a>(base: &Url, segments: impl IntoIterator<Item = &'a str>) -> Url {
        let mut url = base.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.pop_if_empty().extend(segments);
        }
        url
    }

    /// `token` is what this one request may carry.
    async fn get(
        &self,
        url: Url,
        accept: &str,
        what: &str,
        token: Option<&str>,
    ) -> Result<Response, GitHubError> {
        let mut request = self.client.get(url).header(ACCEPT, accept);
        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = request
            .send()
            .await
            .map_err(|e| GitHubError::Network(e.without_url().to_string()))?;
        if response.status().is_success() {
            return Ok(response);
        }
        Err(self.failure(response, what).await)
    }

    async fn failure(&self, response: Response, what: &str) -> GitHubError {
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.text().await.unwrap_or_default();
        let mut message = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["message"].as_str().map(str::to_string))
            .unwrap_or_else(|| status.canonical_reason().unwrap_or("error").to_string());
        // An answer that quotes the request must not carry the token onward.
        if let Some(token) = &self.token {
            message = message.replace(token.trim(), "[redacted]");
        }
        let message: String = message.chars().take(300).collect();
        let limited = status == StatusCode::TOO_MANY_REQUESTS
            || (status == StatusCode::FORBIDDEN
                && (header(&headers, "x-ratelimit-remaining") == Some(0)
                    || headers.contains_key(RETRY_AFTER)
                    || message.to_ascii_lowercase().contains("rate limit")));
        if limited {
            return GitHubError::RateLimited {
                status: status.as_u16(),
                message,
                reset_epoch_s: header(&headers, "x-ratelimit-reset"),
                advice: if self.token.is_some() {
                    "Wait for the limit to reset"
                } else {
                    "Set GITHUB_TOKEN to raise the limit from 60 to 5000 requests an hour"
                },
            };
        }
        if status == StatusCode::NOT_FOUND {
            return GitHubError::NotFound(what.to_string());
        }
        GitHubError::Refused {
            status: status.as_u16(),
            message,
        }
    }

    async fn tree(&self, target: &RepoRef, what: &str) -> Result<Tree, GitHubError> {
        let git_ref = target.git_ref.as_deref().unwrap_or("HEAD");
        let mut url = Self::url(
            &self.api,
            [
                "repos",
                &target.owner,
                &target.repo,
                "git",
                "trees",
                git_ref,
            ],
        );
        url.set_query(Some("recursive=1"));
        let response = self
            .get(
                url,
                "application/vnd.github+json",
                what,
                self.token.as_deref(),
            )
            .await?;
        let body = read_capped(response, MAX_TREE_BYTES)
            .await?
            .ok_or_else(|| GitHubError::Network("the tree listing is too large".into()))?;
        serde_json::from_slice(&body)
            .map_err(|e| GitHubError::Network(format!("unreadable tree listing: {e}")))
    }

    /// With a token, blobs by hash (consistent, and works for private
    /// repositories). Without one, and in public-only mode, the raw host and no
    /// credential: it spends none of the API quota and serves only what is
    /// public.
    async fn download(
        &self,
        target: &RepoRef,
        entry: &Entry,
        what: &str,
    ) -> Result<Download, GitHubError> {
        let token = self.token.as_deref().filter(|_| !self.public_only);
        let url = if token.is_some() {
            Self::url(
                &self.api,
                [
                    "repos",
                    &target.owner,
                    &target.repo,
                    "git",
                    "blobs",
                    &entry.sha,
                ],
            )
        } else {
            let git_ref = target.git_ref.as_deref().unwrap_or("HEAD");
            Self::url(
                &self.raw,
                [target.owner.as_str(), &target.repo, git_ref]
                    .into_iter()
                    .chain(entry.path.split('/')),
            )
        };
        let what = format!("{what}: {}", entry.path);
        let response = self
            .get(url, "application/vnd.github.raw+json", &what, token)
            .await?;
        let path = entry.path.clone();
        let Some(bytes) = read_capped(response, MAX_FILE_BYTES).await? else {
            return Ok(Download::TooLarge(path));
        };
        // Binary files are not reviewed code.
        Ok(match String::from_utf8(bytes) {
            Ok(text) => Download::File(SourceFile::new(path, text)),
            Err(_) => Download::NotText(path),
        })
    }

    /// What the repository's own metadata says. Anything but a plain
    /// `"private": false` counts as private.
    async fn says_public(&self, target: &RepoRef, what: &str) -> Result<bool, GitHubError> {
        let url = Self::url(&self.api, ["repos", &target.owner, &target.repo]);
        let response = self
            .get(
                url,
                "application/vnd.github+json",
                what,
                self.token.as_deref(),
            )
            .await?;
        let body = read_capped(response, MAX_METADATA_BYTES)
            .await?
            .unwrap_or_default();
        Ok(serde_json::from_slice::<serde_json::Value>(&body).is_ok_and(|v| v["private"] == false))
    }

    /// Whether the public directory may name this repository. Without a token
    /// GitHub only ever served public ones. With one, the repository says so
    /// itself, and any doubt means no.
    pub async fn is_public(&self, target: &RepoRef) -> bool {
        self.token.is_none()
            || self
                .says_public(target, "visibility")
                .await
                .unwrap_or(false)
    }

    pub async fn fetch(
        &self,
        target: &RepoRef,
        progress: &(dyn Fn(Progress) + Send + Sync),
    ) -> Result<Snapshot, GitHubError> {
        match self.snapshot(target, progress).await {
            Err(GitHubError::NotFound(what)) if self.public_only => {
                Err(GitHubError::NotPublic(what))
            }
            other => other,
        }
    }

    async fn snapshot(
        &self,
        target: &RepoRef,
        progress: &(dyn Fn(Progress) + Send + Sync),
    ) -> Result<Snapshot, GitHubError> {
        let mut what = format!("{}/{}", target.owner, target.repo);
        if let Some(git_ref) = &target.git_ref {
            what.push_str(&format!(" at `{git_ref}`"));
        }
        progress(Progress::Listing);
        // A private repository is refused as a missing one, before a single
        // name is listed. Without a token GitHub serves only public ones.
        if self.public_only && self.token.is_some() && !self.says_public(target, &what).await? {
            return Err(GitHubError::NotFound(what));
        }
        let tree = self.tree(target, &what).await?;
        let tree_truncated = tree.truncated;

        let (mut total, mut non_production) = (0, 0);
        let mut oversized = Vec::new();
        let mut chosen = Vec::new();
        for entry in tree.tree {
            if entry.kind != "blob" {
                continue;
            }
            total += 1;
            // Mode 120000 is a symbolic link: its content is only a path.
            if entry.mode == "120000"
                || paths::is_dependency(&entry.path)
                || !paths::is_scannable(&entry.path)
            {
                continue;
            }
            if paths::is_non_production(&entry.path) {
                non_production += 1;
            } else if entry.size > MAX_FILE_BYTES {
                oversized.push(entry.path.clone());
            } else {
                chosen.push(entry);
            }
        }
        let eligible = chosen.len();
        // Within a tier, files nearer the root first.
        chosen.sort_by_cached_key(|e| (tier(&e.path), e.path.matches('/').count(), e.path.clone()));
        chosen.truncate(MAX_FILES);
        let mut bytes = 0;
        chosen.retain(|e| {
            let fits = bytes + e.size <= MAX_SCAN_BYTES;
            if fits {
                bytes += e.size;
            }
            fits
        });
        let capped = eligible - chosen.len();

        let wanted = chosen.len();
        let done = AtomicUsize::new(0);
        let downloads: Vec<Download> = stream::iter(chosen)
            .map(|entry: Entry| {
                let (done, what) = (&done, &what);
                async move {
                    let file = self.download(target, &entry, what).await?;
                    progress(Progress::Downloading {
                        done: done.fetch_add(1, Ordering::Relaxed) + 1,
                        total: wanted,
                    });
                    Ok::<_, GitHubError>(file)
                }
            })
            .buffer_unordered(CONCURRENCY)
            .try_collect()
            .await?;
        let mut files = Vec::new();
        let mut unreadable = Vec::new();
        for download in downloads {
            match download {
                Download::File(file) => files.push(file),
                Download::NotText(path) => unreadable.push(path),
                Download::TooLarge(path) => oversized.push(path),
            }
        }
        unreadable.sort();
        Ok(Snapshot {
            files,
            unreadable,
            capped,
            total_repo_files: total,
            eligible_files: eligible,
            non_production_files: non_production,
            oversized,
            tree_truncated,
        })
    }
}
