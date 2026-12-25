//! `parseGitHubRepo`: one strict reading of whatever a person pasted.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoRef {
    pub owner: String,
    pub repo: String,
    /// Branch, tag or commit from a `/tree/` or `/blob/` URL. Only the first
    /// segment: a URL cannot say where a branch name containing `/` ends.
    pub git_ref: Option<String>,
    /// What followed the ref. The whole repository is still scanned.
    pub subpath: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepoInputError {
    #[error("enter a GitHub repository as owner/repo or https://github.com/owner/repo")]
    Empty,
    #[error("`{0}` is a GitHub profile, not a repository. Use owner/repo, for example {0}/project")]
    ProfileOnly(String),
    #[error("only github.com repositories can be scanned")]
    NotGitHub,
    #[error("remove the credential from the URL; the worker never takes one from an address")]
    Credentials,
    #[error("not a valid GitHub repository address: {0}")]
    Invalid(&'static str),
}

fn valid_owner(owner: &str) -> bool {
    (1..=39).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !owner.starts_with('-')
}

fn valid_name(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn valid_ref(git_ref: &str) -> bool {
    (1..=200).contains(&git_ref.len())
        && !git_ref.contains("..")
        && git_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+@".contains(&b))
}

pub fn parse_github_repo(input: &str) -> Result<RepoRef, RepoInputError> {
    let mut text = input.trim();
    if text.is_empty() {
        return Err(RepoInputError::Empty);
    }
    if text.len() > 500 || text.contains(char::is_whitespace) {
        return Err(RepoInputError::Invalid("spaces or an oversized address"));
    }
    text = text.split(['?', '#']).next().unwrap_or(text);

    // `url_form` means the text named a host, so the host must be GitHub.
    let mut url_form = false;
    if let Some(rest) = text.strip_prefix("git@github.com:") {
        text = rest;
    } else if let Some((scheme, rest)) = text.split_once("://") {
        if !matches!(scheme.to_ascii_lowercase().as_str(), "https" | "http") {
            return Err(RepoInputError::Invalid("only http and https URLs"));
        }
        url_form = true;
        text = rest;
    }
    let mut parts: Vec<&str> = text.trim_end_matches('/').split('/').collect();
    let first = parts.first().copied().unwrap_or_default();
    if first.contains('@') && first.len() > 1 && !first.starts_with('@') {
        return Err(RepoInputError::Credentials);
    }
    let host = first.to_ascii_lowercase();
    if host == "github.com" || host == "www.github.com" {
        parts.remove(0);
    } else if url_form || (host.contains('.') && parts.len() > 1) {
        // Owners cannot contain a dot, so this was meant as a host name.
        return Err(RepoInputError::NotGitHub);
    }

    let (owner, rest) = match parts.split_first() {
        Some((owner, rest)) => (owner.trim_start_matches('@'), rest),
        None => return Err(RepoInputError::Empty),
    };
    if !valid_owner(owner) {
        return Err(RepoInputError::Invalid("the owner name"));
    }
    let Some((name, rest)) = rest.split_first() else {
        return Err(RepoInputError::ProfileOnly(owner.to_string()));
    };
    let name = name.strip_suffix(".git").unwrap_or(name);
    if !valid_name(name) {
        return Err(RepoInputError::Invalid("the repository name"));
    }

    let (git_ref, subpath) = match rest {
        [] => (None, None),
        ["tree" | "blob", git_ref, subpath @ ..] => {
            if !valid_ref(git_ref) || subpath.iter().any(|p| matches!(*p, ".." | "")) {
                return Err(RepoInputError::Invalid("the branch, tag or path"));
            }
            let subpath = (!subpath.is_empty()).then(|| subpath.join("/"));
            (Some((*git_ref).to_string()), subpath)
        }
        _ => {
            return Err(RepoInputError::Invalid(
                "only /tree/<ref> or /blob/<ref> may follow the repository",
            ));
        }
    };
    Ok(RepoRef {
        owner: owner.to_string(),
        repo: name.to_string(),
        git_ref,
        subpath,
    })
}
