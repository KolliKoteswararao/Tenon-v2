//! `TENON_GITHUB_PUBLIC_ONLY=true`: a public worker may hold a GitHub token
//! when it refuses every repository GitHub does not call public.

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use common::{Repo, github, repo, serve};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tenon_worker::github::GitHub;
use tenon_worker::{AppState, DEFAULT_ORIGINS, Limits, Settings, TrustProxy, app};

const TOKEN: &str = "github_pat_s3cret";
const FLAG: &str = "TENON_GITHUB_PUBLIC_ONLY";
/// Reserved for documentation: the worker counts it as public and cannot
/// listen on it, so nothing is ever opened to the network.
const PUBLIC_BIND: &str = "192.0.2.1:8788";
const PUBLIC: &str = r#"{"private": false}"#;
const PRIVATE: &str = r#"{"private": true}"#;

// ---- Startup ----

/// Starts the real binary with only these settings and returns what it said by
/// the time it was listening or had given up.
fn start_up(settings: &[(&str, &str)]) -> String {
    let data = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_tenon-worker"));
    for name in [
        "GITHUB_TOKEN",
        FLAG,
        "TENON_OPERATOR_TOKEN",
        "TENON_TRUST_PROXY",
        "TENON_INGEST_TOKEN_SHA256",
        "TENON_WORKER_ADDR",
        "TENON_WORKER_ALLOWED_HOSTS",
        "TENON_WORKER_ORIGINS",
    ] {
        command.env_remove(name);
    }
    let mut child = command
        .env("TENON_WORKER_DATA_DIR", data.path().join("data"))
        .env("TENON_WORKER_DB", data.path().join("cache.db"))
        .envs(settings.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    for line in BufReader::new(child.stderr.take().unwrap()).lines() {
        let line = line.unwrap();
        said.push_str(&line);
        said.push('\n');
        if line.contains("listening on") {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(!said.contains(TOKEN), "the token was printed: {said}");
    said
}

/// Public and proxied binds, as `(address, trusted proxy)`.
const EXPOSED: [(&str, &str); 3] = [
    (PUBLIC_BIND, "off"),
    ("127.0.0.1:0", "fly"),
    ("127.0.0.1:0", "xff"),
];

#[test]
fn without_the_flag_an_exposed_worker_still_refuses_a_token() {
    for (address, proxy) in EXPOSED {
        let settings = [
            ("GITHUB_TOKEN", TOKEN),
            ("TENON_WORKER_ADDR", address),
            ("TENON_TRUST_PROXY", proxy),
        ];
        let said = start_up(&settings);
        assert!(
            said.contains("refusing to listen"),
            "{address} {proxy}: {said}"
        );
    }
}

#[test]
fn only_the_word_true_turns_the_flag_on() {
    for value in ["", "1", "yes", "TRUE", "True", " true", "false"] {
        let said = start_up(&[
            ("GITHUB_TOKEN", TOKEN),
            ("TENON_WORKER_ADDR", "127.0.0.1:0"),
            ("TENON_TRUST_PROXY", "fly"),
            (FLAG, value),
        ]);
        assert!(said.contains("refusing to listen"), "{value:?}: {said}");
    }
}

#[test]
fn with_the_flag_an_exposed_worker_starts_without_an_operator_token() {
    for (address, proxy) in EXPOSED {
        let said = start_up(&[
            ("GITHUB_TOKEN", TOKEN),
            ("TENON_WORKER_ADDR", address),
            ("TENON_TRUST_PROXY", proxy),
            (FLAG, "true"),
        ]);
        assert!(!said.contains("refusing"), "{address} {proxy}: {said}");
        // It got as far as listening, or trying to.
        assert!(
            said.contains("listening on") || said.contains(PUBLIC_BIND),
            "{address} {proxy}: {said}"
        );
    }
}

// ---- Scans ----

struct Worker {
    base: String,
    data: tempfile::TempDir,
    mock: std::sync::Arc<Repo>,
}

fn source() -> Repo {
    repo(&[("src/a.ts", "export const x = 1;")])
}

fn with_metadata(answers: &[&'static str]) -> Repo {
    Repo {
        metadata: answers.to_vec(),
        ..source()
    }
}

/// A public-only worker on a public address with a token and no operator.
async fn public_only(mock: Repo) -> Worker {
    let (github_base, mock) = github(mock).await;
    let data = tempfile::tempdir().unwrap();
    let state = AppState::new(Settings {
        github: GitHub::with_bases(&github_base, &github_base, Some(TOKEN.into()))
            .unwrap()
            .public_only(true),
        data_dir: data.path().to_path_buf(),
        cache_path: data.path().join("worker-cache.db"),
        ingest_tokens: Vec::new(),
        origins: DEFAULT_ORIGINS.map(String::from).to_vec(),
        allowed_hosts: Vec::new(),
        operator_token: None,
        public_bind: true,
        trust_proxy: TrustProxy::Off,
        limits: Limits::default(),
    })
    .unwrap();
    Worker {
        base: serve(app(state)).await,
        data,
        mock,
    }
}

impl Worker {
    /// The last event of an anonymous scan of `octo/repo`.
    async fn scan(&self) -> (String, Value) {
        let response = Client::new()
            .post(format!("{}/v1/scan/stream", self.base))
            .body(json!({"repo": "octo/repo"}).to_string())
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(!text.contains(TOKEN), "the token was sent: {text}");
        let block = text.trim_end().rsplit("\n\n").next().unwrap();
        let field = |name: &str| block.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        (
            field("event: ").to_string(),
            serde_json::from_str(field("data: ")).unwrap(),
        )
    }

    fn stored(&self) -> i64 {
        rusqlite::Connection::open(self.data.path().join("worker-cache.db"))
            .unwrap()
            .query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0))
            .unwrap()
    }

    fn requests(&self) -> Vec<String> {
        self.mock.requests.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn health_says_the_worker_reads_public_repositories_only() {
    let worker = public_only(source()).await;
    let health = Client::new()
        .get(format!("{}/health", worker.base))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let health: Value = serde_json::from_str(&health).unwrap();
    assert_eq!(health["public_only"], true);
    assert_eq!(health["github_token"], true);
    assert!(!health.to_string().contains(TOKEN));
}

#[tokio::test]
async fn a_visitor_scans_a_public_repository_and_it_is_stored() {
    let worker = public_only(with_metadata(&[PUBLIC])).await;
    let (event, body) = worker.scan().await;
    assert_eq!(event, "result", "{body}");
    assert_eq!(worker.stored(), 1);
    // Visibility was settled before anything was listed or downloaded.
    assert_eq!(worker.requests()[0], "/repos/octo/repo");
}

#[tokio::test]
async fn a_private_repository_looks_missing_and_nothing_is_read_or_stored() {
    let missing = public_only(Repo {
        fail: Some((404, "Not Found", vec![])),
        ..Repo::default()
    })
    .await;
    let (_, expected) = missing.scan().await;
    assert_eq!(expected["status"], 404);
    assert_eq!(expected["code"], "github_not_found");

    // Anything but a plain `"private": false` is treated as private.
    for answer in [PRIVATE, "{}", r#"{"private": null}"#, "not json"] {
        let worker = public_only(with_metadata(&[answer])).await;
        let (event, body) = worker.scan().await;
        assert_eq!(event, "error", "{answer}");
        assert_eq!(body, expected, "{answer}");
        assert_eq!(worker.requests(), ["/repos/octo/repo"], "{answer}");
        assert_eq!(worker.stored(), 0, "{answer}");
        let kept = Client::new()
            .get(format!("{}/v1/scans/octo/repo", worker.base))
            .send()
            .await
            .unwrap();
        assert_eq!(kept.status(), StatusCode::NOT_FOUND, "{answer}");
    }
}

#[tokio::test]
async fn a_repository_made_private_during_its_scan_is_not_stored() {
    let worker = public_only(with_metadata(&[PUBLIC, PRIVATE])).await;
    assert_eq!(worker.scan().await.0, "result");
    assert_eq!(worker.stored(), 0);
}

#[tokio::test]
async fn a_refusal_does_not_mention_the_workers_token() {
    let missing = Repo {
        fail: Some((404, "Not Found", vec![])),
        ..Repo::default()
    };
    for mock in [missing, with_metadata(&[PRIVATE])] {
        let worker = public_only(mock).await;
        let (_, body) = worker.scan().await;
        let message = body["message"].as_str().unwrap();
        assert!(message.contains("octo/repo"), "{message}");
        assert!(!message.to_ascii_lowercase().contains("token"), "{message}");
    }

    // Nor does the refusal of an address that carries a credential.
    let worker = public_only(source()).await;
    let response = Client::new()
        .post(format!("{}/v1/scan/stream", worker.base))
        .body(json!({"repo": "https://someone:hunter2@github.com/octo/repo"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = response.text().await.unwrap();
    assert!(!text.contains("GITHUB_TOKEN"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
}
