//! Regressions for the 2026-12-23 audit: C2 (private results and worker
//! authentication), H9 (denial of service) and M4 (honest coverage, errors).

mod common;

use std::time::Duration;

use common::{Repo, github, repo, serve};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tenon_worker::github::GitHub;
use tenon_worker::{AppState, DEFAULT_ORIGINS, Limits, Settings, TrustProxy, app, check_exposure};

struct Worker {
    base: String,
    data: tempfile::TempDir,
}

#[derive(Default)]
struct Setup {
    token: Option<&'static str>,
    operator: Option<&'static str>,
    public_bind: bool,
    trust_proxy: TrustProxy,
    limits: Limits,
}

async fn start(github_base: &str, setup: Setup) -> Worker {
    let data = tempfile::tempdir().unwrap();
    let state = AppState::new(Settings {
        github: GitHub::with_bases(github_base, github_base, setup.token.map(str::to_string))
            .unwrap(),
        data_dir: data.path().to_path_buf(),
        cache_path: data.path().join("cache.db"),
        ingest_tokens: Vec::new(),
        origins: DEFAULT_ORIGINS.map(String::from).to_vec(),
        allowed_hosts: Vec::new(),
        operator_token: setup.operator.map(str::to_string),
        public_bind: setup.public_bind,
        trust_proxy: setup.trust_proxy,
        limits: setup.limits,
    })
    .unwrap();
    Worker {
        base: serve(app(state)).await,
        data,
    }
}

async fn worker(mock: Repo, setup: Setup) -> Worker {
    let (base, _) = github(mock).await;
    start(&base, setup).await
}

async fn send(request: reqwest::RequestBuilder) -> (StatusCode, String) {
    let response = request.send().await.unwrap();
    (response.status(), response.text().await.unwrap())
}

impl Worker {
    async fn get(&self, path: &str, bearer: Option<&str>) -> (StatusCode, String) {
        let mut request = Client::new().get(format!("{}{path}", self.base));
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        send(request).await
    }

    async fn post(&self, path: &str, body: &str, bearer: Option<&str>) -> (StatusCode, String) {
        let mut request = Client::new()
            .post(format!("{}{path}", self.base))
            .body(body.to_string());
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        send(request).await
    }

    /// The last event of a scan stream.
    async fn scan(&self, bearer: Option<&str>) -> (String, Value) {
        let (status, text) = self
            .post("/v1/scan/stream", r#"{"repo": "octo/repo"}"#, bearer)
            .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let block = text.trim_end().rsplit("\n\n").next().unwrap();
        let field = |name: &str| block.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        (
            field("event: ").to_string(),
            serde_json::from_str(field("data: ")).unwrap(),
        )
    }
}

fn small() -> Repo {
    repo(&[("src/a.ts", "export const x = 1;")])
}

// ---- C2 ----

#[tokio::test]
async fn a_private_result_is_served_only_to_the_operator() {
    let setup = Setup {
        token: Some("ghp"),
        operator: Some("op-secret"),
        ..Setup::default()
    };
    // The stand-in cannot confirm the repository is public.
    let worker = worker(small(), setup).await;
    assert_eq!(worker.scan(None).await.0, "result");
    for bearer in [None, Some("wrong"), Some("op-secre"), Some("")] {
        let (status, body) = worker.get("/v1/scans/octo/repo", bearer).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{bearer:?} {body}");
        let (_, body) = worker
            .get("/v1/scans/octo/repo?optional=true", bearer)
            .await;
        assert_eq!(body, "null", "{bearer:?}");
    }
    let (status, _) = worker.get("/v1/scans/octo/repo", Some("op-secret")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_public_worker_with_a_github_token_only_scans_for_the_operator() {
    let setup = Setup {
        token: Some("ghp"),
        operator: Some("op-secret"),
        public_bind: true,
        ..Setup::default()
    };
    let worker = worker(small(), setup).await;
    for bearer in [None, Some("wrong")] {
        let (status, body) = worker
            .post("/v1/scan/stream", r#"{"repo": "octo/repo"}"#, bearer)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
    assert_eq!(worker.scan(Some("op-secret")).await.0, "result");
}

#[test]
fn a_github_token_on_a_reachable_address_needs_an_operator_token() {
    let public = "0.0.0.0:8788".parse().unwrap();
    let loopback = "127.0.0.1:8788".parse().unwrap();
    assert!(check_exposure(public, true, false, TrustProxy::Off).is_err());
    assert!(check_exposure("[::]:1".parse().unwrap(), true, false, TrustProxy::Off).is_err());
    assert!(check_exposure(public, true, true, TrustProxy::Off).is_ok());
    assert!(check_exposure(public, false, false, TrustProxy::Off).is_ok());
    assert!(check_exposure(loopback, true, false, TrustProxy::Off).is_ok());
}

/// A trusted proxy means the network reaches this worker, whatever it binds.
#[test]
fn behind_a_trusted_proxy_loopback_needs_an_operator_token_too() {
    let loopback = "127.0.0.1:8788".parse().unwrap();
    for trust in [TrustProxy::Fly, TrustProxy::Xff] {
        assert!(check_exposure(loopback, true, false, trust).is_err());
        assert!(check_exposure(loopback, true, true, trust).is_ok());
        assert!(check_exposure(loopback, false, false, trust).is_ok());
    }
}

#[tokio::test]
async fn behind_a_trusted_proxy_only_the_operator_spends_the_github_token() {
    let setup = Setup {
        token: Some("ghp"),
        operator: Some("op-secret"),
        trust_proxy: TrustProxy::Xff,
        ..Setup::default()
    };
    let worker = worker(small(), setup).await;
    let (status, body) = worker
        .post("/v1/scan/stream", r#"{"repo": "octo/repo"}"#, None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(worker.scan(Some("op-secret")).await.0, "result");
}

// ---- H9 ----

#[tokio::test]
async fn expensive_requests_are_rate_limited() {
    let limits = Limits {
        requests_per_minute: 3,
        ..Limits::default()
    };
    let setup = Setup {
        limits,
        ..Setup::default()
    };
    let worker = worker(Repo::default(), setup).await;
    for _ in 0..3 {
        let (status, _) = worker.post("/v1/analyze/config", "{", None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, body) = worker.post("/v1/analyze/config", "{", None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(body.contains("rate_limited"));
    let (status, _) = worker.get("/health", None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn scans_beyond_the_concurrency_limit_are_turned_away() {
    let limits = Limits {
        concurrent_scans: 0,
        queue_wait: Duration::from_millis(10),
        ..Limits::default()
    };
    let setup = Setup {
        limits,
        ..Setup::default()
    };
    let worker = worker(small(), setup).await;
    let (status, body) = worker
        .post("/v1/scan/stream", r#"{"repo": "octo/repo"}"#, None)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("scan_busy"), "{body}");
}

#[tokio::test]
async fn a_scan_that_runs_too_long_is_cut_off() {
    let limits = Limits {
        scan_timeout: Duration::from_millis(1),
        ..Limits::default()
    };
    let setup = Setup {
        limits,
        ..Setup::default()
    };
    let (event, error) = worker(small(), setup).await.scan(None).await;
    assert_eq!(
        (event.as_str(), &error["code"]),
        ("error", &json!("scan_timeout"))
    );
}

// ---- M4 ----

#[tokio::test]
async fn every_way_of_skipping_a_file_is_reported_as_partial() {
    let huge = "a".repeat(1_000_001);
    let near = "a".repeat(999_000);
    let paths: Vec<String> = (0..25).map(|i| format!("src/f{i}.ts")).collect();
    let capped: Vec<(&str, &str)> = paths.iter().map(|p| (p.as_str(), near.as_str())).collect();
    let mut binary = repo(&[("src/a.ts", "export {};"), ("src/b.ts", "x")]);
    binary.binary = vec!["src/b.ts".into()];
    for (name, mock, scanned) in [
        (
            "oversized",
            repo(&[("src/a.ts", "export {};"), ("src/b.ts", &huge)]),
            1,
        ),
        ("binary", binary, 1),
        ("byte cap", repo(&capped), 20),
    ] {
        let worker = worker(mock, Setup::default()).await;
        let (event, payload) = worker.scan(None).await;
        assert_eq!(event, "result", "{name}: {payload}");
        assert_eq!(payload["partial"], true, "{name}");
        assert_eq!(payload["files_scanned"], scanned, "{name}");
        assert!(
            !payload["warnings"].as_array().unwrap().is_empty(),
            "{name}"
        );
        // The directory row the badge is built from says so too, with a date.
        let (_, list) = worker.get("/v1/scans", None).await;
        let list: Value = serde_json::from_str(&list).unwrap();
        let row = &list["scans"][0];
        assert_eq!(row["partial"], true, "{name}");
        for value in [&row["scanned_at"], &payload["scanned_at"]] {
            let text = value.as_str().unwrap();
            assert!(text.starts_with("20") && text.ends_with('Z'), "{text}");
        }
    }
}

#[tokio::test]
async fn internal_errors_do_not_reach_clients() {
    let mock = Repo {
        bad_tree: Some("<html>proxy at 10.0.0.7</html>"),
        ..Repo::default()
    };
    let (_, error) = worker(mock, Setup::default()).await.scan(None).await;
    assert_eq!(error["code"], "github_unreachable");
    let message = error["message"].as_str().unwrap();
    for leak in ["expected value", "line 1", "10.0.0.7"] {
        assert!(!message.contains(leak), "{message}");
    }

    let worker = worker(small(), Setup::default()).await;
    rusqlite::Connection::open(worker.data.path().join("cache.db"))
        .unwrap()
        .execute_batch("DROP TABLE scans")
        .unwrap();
    let (status, body) = worker.get("/v1/scans/octo/repo", None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!body.contains("table") && !body.contains("scans"), "{body}");
}

/// The status of one rate-limited request carrying `header`.
async fn knock(worker: &Worker, header: (&str, &str)) -> StatusCode {
    let request = Client::new()
        .post(format!("{}/v1/analyze/config", worker.base))
        .header(header.0, header.1)
        .body("{");
    send(request).await.0
}

async fn one_a_minute(trust_proxy: TrustProxy) -> Worker {
    let limits = Limits {
        requests_per_minute: 1,
        ..Limits::default()
    };
    let setup = Setup {
        trust_proxy,
        limits,
        ..Setup::default()
    };
    worker(Repo::default(), setup).await
}

#[tokio::test]
async fn a_forwarded_address_gets_its_own_bucket_only_when_the_proxy_is_trusted() {
    for (trust, name, shared) in [
        (TrustProxy::Off, "x-forwarded-for", true),
        (TrustProxy::Off, "fly-client-ip", true),
        (TrustProxy::Xff, "x-forwarded-for", false),
        (TrustProxy::Fly, "fly-client-ip", false),
        (TrustProxy::Fly, "x-forwarded-for", true),
    ] {
        let worker = one_a_minute(trust).await;
        let first = knock(&worker, (name, "203.0.113.1")).await;
        assert_eq!(first, StatusCode::BAD_REQUEST, "{trust:?} {name}");
        let second = knock(&worker, (name, "203.0.113.2")).await;
        let expected = if shared {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(second, expected, "{trust:?} {name}");
    }
}
