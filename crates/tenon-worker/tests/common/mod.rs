//! A stand-in for api.github.com and raw.githubusercontent.com on loopback.
#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

/// Status, message and response headers.
pub type Failure = (u16, &'static str, Vec<(&'static str, &'static str)>);

#[derive(Default)]
pub struct Repo {
    /// `(path, content)`.
    pub files: Vec<(String, String)>,
    /// Answer every request with this status, message and headers.
    pub fail: Option<Failure>,
    /// Paths whose content is served as bytes that are not UTF-8.
    pub binary: Vec<String>,
    /// Answer the tree listing with this instead.
    pub bad_tree: Option<&'static str>,
    /// Fail only content downloads.
    pub fail_blobs: bool,
    /// Bodies for successive metadata requests, the last one repeating. Empty
    /// means the repository has no metadata to give.
    pub metadata: Vec<&'static str>,
    pub metadata_asked: AtomicUsize,
    pub requests: Mutex<Vec<String>>,
    pub authorization: Mutex<Vec<Option<String>>>,
    pub in_flight: AtomicUsize,
    pub peak: AtomicUsize,
}

pub fn repo(files: &[(&str, &str)]) -> Repo {
    Repo {
        files: files
            .iter()
            .map(|(p, c)| (p.to_string(), c.to_string()))
            .collect(),
        ..Repo::default()
    }
}

async fn answer(State(repo): State<Arc<Repo>>, uri: Uri, headers: HeaderMap) -> Response {
    let path = uri.path().to_string();
    repo.requests.lock().unwrap().push(uri.to_string());
    repo.authorization.lock().unwrap().push(
        headers
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_string()),
    );
    let refused = |status: u16, message: &str, extra: &[(&'static str, &'static str)]| {
        let mut response = (
            StatusCode::from_u16(status).unwrap(),
            json!({"message": message}).to_string(),
        )
            .into_response();
        for (name, value) in extra {
            response.headers_mut().insert(*name, value.parse().unwrap());
        }
        response
    };
    if let Some((status, message, extra)) = &repo.fail {
        return refused(*status, message, extra);
    }
    // `/repos/{owner}/{repo}` and nothing after it.
    if !repo.metadata.is_empty() && path.starts_with("/repos/") && path.split('/').count() == 4 {
        let asked = repo.metadata_asked.fetch_add(1, Ordering::SeqCst);
        return repo.metadata[asked.min(repo.metadata.len() - 1)].into_response();
    }
    if path.contains("/git/trees/") {
        if let Some(body) = repo.bad_tree {
            return body.into_response();
        }
        let tree: Vec<Value> = repo
            .files
            .iter()
            .enumerate()
            .map(|(i, (p, c))| {
                json!({"path": p, "type": "blob", "mode": "100644", "sha": i.to_string(), "size": c.len()})
            })
            .chain([json!({"path": "src", "type": "tree", "mode": "040000", "sha": "t"})])
            .collect();
        return json!({"sha": "abc", "tree": tree, "truncated": false})
            .to_string()
            .into_response();
    }
    if repo.fail_blobs {
        return refused(
            403,
            "API rate limit exceeded",
            &[("x-ratelimit-remaining", "0")],
        );
    }
    let now = repo.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    repo.peak.fetch_max(now, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(2)).await;
    repo.in_flight.fetch_sub(1, Ordering::SeqCst);
    let found = if let Some((_, sha)) = path.split_once("/git/blobs/") {
        sha.parse::<usize>().ok().and_then(|i| repo.files.get(i))
    } else {
        // Raw host: /owner/repo/ref/<path>
        let wanted = path.splitn(5, '/').nth(4).unwrap_or_default();
        repo.files.iter().find(|(p, _)| p == wanted)
    };
    match found {
        Some((path, _)) if repo.binary.contains(path) => vec![0xff_u8, 0xfe, 0x00].into_response(),
        Some((_, content)) => content.clone().into_response(),
        None => refused(404, "Not Found", &[]),
    }
}

/// Serves `router` on a free loopback port and returns its base URL.
pub async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{address}")
}

pub async fn github(repo: Repo) -> (String, Arc<Repo>) {
    let repo = Arc::new(repo);
    let base = serve(Router::new().fallback(answer).with_state(Arc::clone(&repo))).await;
    (base, repo)
}
