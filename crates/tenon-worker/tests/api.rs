mod common;

use common::{Repo, github, repo, serve};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tenon_protocol::canonical::sha256_hex;
use tenon_protocol::crypto::{KeyRing, PublicKey};
use tenon_protocol::receipt::verify_chain;
use tenon_worker::github::GitHub;
use tenon_worker::{AppState, DEFAULT_ORIGINS, Limits, Settings, TrustProxy, app};

const ORIGIN: &str = "http://127.0.0.1:4311";
const AGENT_CONFIG: &str = include_str!("../../../tests/fixtures/agent-config/.mcp.json");

struct Worker {
    base: String,
    client: Client,
    data: tempfile::TempDir,
}

async fn worker_with(mock: Repo, tokens: &[&str]) -> Worker {
    let (github_base, _) = github(mock).await;
    let data = tempfile::tempdir().unwrap();
    let state = AppState::new(Settings {
        github: GitHub::with_bases(&github_base, &github_base, None).unwrap(),
        data_dir: data.path().to_path_buf(),
        cache_path: data.path().join("worker-cache.db"),
        ingest_tokens: tokens.iter().map(|t| t.to_string()).collect(),
        origins: DEFAULT_ORIGINS.map(String::from).to_vec(),
        allowed_hosts: vec!["Tenon-Worker.fly.dev".to_string()],
        operator_token: None,
        public_bind: false,
        trust_proxy: TrustProxy::Off,
        limits: Limits::default(),
    })
    .unwrap();
    Worker {
        base: serve(app(state)).await,
        client: Client::new(),
        data,
    }
}

async fn worker() -> Worker {
    worker_with(Repo::default(), &[]).await
}

impl Worker {
    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let response = self
            .client
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap();
        (response.status(), body(response).await)
    }

    async fn post(&self, path: &str, text: String) -> (StatusCode, Value) {
        let response = self
            .client
            .post(format!("{}{path}", self.base))
            .body(text)
            .send()
            .await
            .unwrap();
        (response.status(), body(response).await)
    }

    /// The `(event, data)` pairs of a finished scan stream.
    async fn scan(&self, repo: &str) -> Vec<(String, Value)> {
        let response = self
            .client
            .post(format!("{}/v1/scan/stream", self.base))
            .body(json!({"repo": repo}).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        response
            .text()
            .await
            .unwrap()
            .split("\n\n")
            .filter_map(|block| {
                let field = |name: &str| block.lines().find_map(|l| l.strip_prefix(name));
                Some((
                    field("event: ")?.to_string(),
                    serde_json::from_str(field("data: ")?).unwrap(),
                ))
            })
            .collect()
    }
}

async fn body(response: reqwest::Response) -> Value {
    serde_json::from_str(&response.text().await.unwrap()).unwrap_or(Value::Null)
}

fn rules(payload: &Value) -> Vec<&str> {
    payload["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn health_reports_configuration_without_secrets() {
    let (status, body) = worker().await.get("/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["service"], "tenon-worker");
    assert_eq!(body["github_token"], false);
    assert_eq!(body["public_only"], false);
    assert_eq!(body["ingest_enabled"], false);
}

#[tokio::test]
async fn foreign_hosts_and_origins_are_refused() {
    let worker = worker().await;
    let url = format!("{}/health", worker.base);
    for (header, value) in [("host", "evil.test"), ("origin", "https://evil.test")] {
        let response = worker
            .client
            .get(&url)
            .header(header, value)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{header}");
    }
    let allowed = worker
        .client
        .get(&url)
        .header("origin", ORIGIN)
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.headers()["access-control-allow-origin"], ORIGIN);
}

#[tokio::test]
async fn preflight_passes_for_both_local_web_origins_on_every_post_route() {
    let worker = worker().await;
    for origin in ["http://127.0.0.1:4311", "http://localhost:4311"] {
        for path in ["/v1/scan/stream", "/v1/analyze/config", "/v1/simulate"] {
            let response = worker
                .client
                .request(reqwest::Method::OPTIONS, format!("{}{path}", worker.base))
                .header("origin", origin)
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "content-type")
                .send()
                .await
                .unwrap();
            let headers = response.headers();
            assert_eq!(response.status(), StatusCode::NO_CONTENT, "{origin} {path}");
            assert_eq!(headers["access-control-allow-origin"], origin);
            assert_eq!(headers["access-control-allow-methods"], "GET, POST");
            assert_eq!(
                headers["access-control-allow-headers"],
                "content-type, authorization"
            );
        }
    }
}

#[tokio::test]
async fn only_loopback_and_configured_hosts_are_served() {
    let worker = worker().await;
    let url = format!("{}/health", worker.base);
    for (host, expected) in [
        ("tenon-worker.fly.dev", StatusCode::OK),
        ("TENON-WORKER.FLY.DEV:443", StatusCode::OK),
        ("127.0.0.1:8788", StatusCode::OK),
        ("other.fly.dev", StatusCode::FORBIDDEN),
        ("tenon-worker.fly.dev.evil.test", StatusCode::FORBIDDEN),
    ] {
        let response = worker
            .client
            .get(&url)
            .header("host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{host}");
    }
}

#[tokio::test]
async fn a_scan_streams_progress_then_the_payload_and_caches_it() {
    let mock = repo(&[
        (".mcp.json", AGENT_CONFIG),
        ("src/server.ts", "export const x = 1;"),
        ("tests/a.test.ts", "eval(x)"),
        ("README.md", "hello"),
    ]);
    let worker = worker_with(mock, &[]).await;
    let events = worker.scan("https://github.com/Octo/Hello.git").await;
    let (last, payload) = events.last().unwrap();
    assert_eq!(last, "result", "{payload}");
    assert!(
        events
            .iter()
            .any(|(e, d)| e == "progress" && d["stage"] == "downloading")
    );
    assert_eq!(payload["owner"], "Octo");
    assert_eq!(payload["repo"], "Hello");
    assert_eq!(payload["total_repo_files"], 4);
    assert_eq!(payload["files_scanned"], 2);
    assert_eq!(payload["files_skipped_non_production"], 1);
    assert_eq!(payload["partial"], false);
    assert_eq!(
        payload["owasp_matrix"]["tiles"].as_array().unwrap().len(),
        20
    );
    assert!(rules(payload).contains(&"TENON-SUPPLY-02"), "{payload}");

    let (status, cached) = worker.get("/v1/scans/octo/hello").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&cached, payload);
}

#[tokio::test]
async fn bad_input_is_a_400_and_github_errors_keep_their_status() {
    let mock = Repo {
        fail: Some((404, "Not Found", vec![])),
        ..Repo::default()
    };
    let worker = worker_with(mock, &[]).await;
    let (status, error) = worker
        .post("/v1/scan/stream", json!({"repo": "octocat"}).to_string())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"]["code"], "invalid_repository");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("profile")
    );
    let (status, _) = worker.post("/v1/scan/stream", "not json".into()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let events = worker.scan("octo/missing").await;
    let (last, error) = events.last().unwrap();
    assert_eq!(last, "error");
    assert_eq!(error["status"], 404);
    assert_eq!(error["code"], "github_not_found");

    let (status, _) = worker.get("/v1/scans/octo/missing").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn built_in_fixtures_are_scanned_on_lookup() {
    let worker = worker().await;
    for name in [
        "vulnerable-mcp-server",
        "hardened-mcp-server",
        "agent-config",
        "python-agent",
    ] {
        let (status, payload) = worker
            .get(&format!("/v1/scans/tenon-fixtures/{name}"))
            .await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert_eq!(payload["source"], "fixture");
        assert!(payload["files_scanned"].as_u64().unwrap() > 0);
    }
    let (_, bad) = worker
        .get("/v1/scans/tenon-fixtures/vulnerable-mcp-server")
        .await;
    let (_, good) = worker
        .get("/v1/scans/tenon-fixtures/hardened-mcp-server")
        .await;
    assert!(bad["score"].as_u64() < good["score"].as_u64());
}

#[tokio::test]
async fn a_pasted_config_is_audited_and_wrapped() {
    let worker = worker().await;
    let (status, body) = worker.post("/v1/analyze/config", AGENT_CONFIG.into()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for rule in ["TENON-SUPPLY-02", "TENON-AUTH-03", "TENON-GUARD-02"] {
        assert!(rules(&body).contains(&rule), "{rule}: {body}");
    }
    assert!(body["graph"]["nodes"].as_array().unwrap().len() >= 3);
    let wrapped: Value = serde_json::from_str(body["wrapped_mcp_json"].as_str().unwrap()).unwrap();
    for server in ["files", "github", "remote"] {
        assert_eq!(wrapped["mcpServers"][server]["command"], "tenon");
        assert_eq!(wrapped["mcpServers"][server]["args"][0], "proxy");
    }
    assert!(
        body["tenon_toml"]
            .as_str()
            .unwrap()
            .contains("mode = \"audit\"")
    );
    let lock: Value = serde_json::from_str(body["mcp_lock_json"].as_str().unwrap()).unwrap();
    assert_eq!(lock["tools_status"], "pending_live_capture");
    assert!(lock["servers"]["remote"].is_object());
}

#[tokio::test]
async fn pasted_secrets_are_reported_but_never_echoed_into_findings_or_lock() {
    let secret = format!("ghp_{}", "a1B2".repeat(9));
    let config =
        json!({"mcpServers": {"gh": {"command": "node", "args": ["s.js", "--token", secret],
        "env": {"GITHUB_TOKEN": secret}}}})
        .to_string();
    let (status, mut body) = worker().await.post("/v1/analyze/config", config).await;
    assert_eq!(status, StatusCode::OK);
    assert!(rules(&body).contains(&"TENON-SECRET-01"));
    // The wrapped file is the user's own config and keeps what it had.
    body.as_object_mut().unwrap().remove("wrapped_mcp_json");
    assert!(!body.to_string().contains(&secret), "{body}");
}

#[tokio::test]
async fn a_config_that_cannot_be_audited_is_a_400() {
    let worker = worker().await;
    for text in ["{", "[]", r#"{"mcpServers": {}}"#, r#"{"name": "x"}"#] {
        let (status, body) = worker.post("/v1/analyze/config", text.into()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert_eq!(body["error"]["code"], "invalid_config");
    }
}

#[tokio::test]
async fn all_four_attacks_are_stopped_with_signed_receipts() {
    let worker = worker().await;
    let (status, body) = worker.post("/v1/simulate", "{}".into()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let scenarios = body["scenarios"].as_array().unwrap();
    let ids: Vec<&str> = scenarios
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "rug_pull",
            "poisoned_issue",
            "rogue_client",
            "fake_read_only_sql"
        ]
    );

    for scenario in scenarios {
        assert_eq!(scenario["outcome"], "blocked");
        let steps = scenario["steps"].as_array().unwrap();
        for step in steps {
            assert!(!step["narration"].as_str().unwrap().is_empty());
            assert!(!step["wire"]["phase"].as_str().unwrap().is_empty());
            assert!(matches!(
                step["wire"]["taint_state"].as_str(),
                Some("CLEAN" | "TAINTED")
            ));
        }
        assert!(steps.iter().any(|s| s["status"] == "block"));
        assert!(steps.iter().any(|s| {
            s["wire"]["receipt"]["hash"]
                .as_str()
                .is_some_and(|h| h.len() == 64)
        }));
    }

    let step = |scenario: usize, phase: &str| {
        scenarios[scenario]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["wire"]["phase"] == phase)
            .unwrap_or_else(|| panic!("no {phase} in {scenario}"))
            .clone()
    };
    assert!(step(0, "SYN")["wire"]["headers"]["x-tenon-sig"].is_string());
    assert_eq!(
        step(0, "RST")["wire"]["frame"]["body"]["reason"],
        "SCHEMA_DRIFT_RUG_PULL"
    );
    let taint = scenarios[1].to_string();
    assert!(taint.contains("TAINTED") && taint.contains("~/.bashrc"));
    assert!(scenarios[2].to_string().contains("SESSION_UNKNOWN"));
    assert!(scenarios[2].to_string().contains("UNKNOWN_IDENTITY"));
    assert!(
        scenarios[3]
            .to_string()
            .contains("DELETE inside a query modifies data")
    );

    // Simulations are signed but never written down: each request is its own
    // chain, and nothing grows on disk however often it is called.
    let key = PublicKey::from_hex(body["public_key"].as_str().unwrap()).unwrap();
    for scenario in scenarios {
        let mut seqs = Vec::new();
        for step in scenario["steps"].as_array().unwrap() {
            let receipt = &step["wire"]["receipt"];
            if let Some(hash) = receipt["hash"].as_str() {
                let message = format!("tenon/v1/receipt\0{hash}");
                key.verify_bytes(message.as_bytes(), receipt["signature"].as_str().unwrap())
                    .unwrap();
                seqs.push(receipt["seq"].as_u64().unwrap());
            }
        }
        assert!(!seqs.is_empty());
        assert_eq!(seqs, (1..=seqs.len() as u64).collect::<Vec<_>>());
    }
    assert!(!worker.data.path().join("simulate.db").exists());
}

#[tokio::test]
async fn one_scenario_can_be_run_alone() {
    let worker = worker().await;
    let (_, body) = worker
        .post("/v1/simulate", r#"{"scenario": "rogue_client"}"#.into())
        .await;
    assert_eq!(body["scenarios"].as_array().unwrap().len(), 1);
    let (status, body) = worker
        .post("/v1/simulate", r#"{"scenario": "nope"}"#.into())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "unknown_scenario");
}

fn batch() -> Value {
    json!({"source": "ci", "receipts": [{
        "timestamp_ms": 1_800_000_000_000_u64,
        "session_id": "build-42",
        "client_id": "gh-actions",
        "tool": "write_file",
        "decision": "BLOCK",
        "taint": "TAINTED",
        "request_sha256": "a".repeat(64),
        "detail": format!("token=ghp_{} \u{202E}hidden", "a1B2".repeat(9)),
    }]})
}

impl Worker {
    async fn ingest(&self, token: Option<&str>, body: &Value) -> (StatusCode, Value) {
        let mut request = self
            .client
            .post(format!("{}/v1/ingest", self.base))
            .body(body.to_string());
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        (response.status(), crate::body(response).await)
    }
}

#[tokio::test]
async fn ingest_is_closed_until_a_token_hash_is_configured() {
    let (status, body) = worker().await.ingest(Some("anything"), &batch()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "ingest_disabled");
}

#[tokio::test]
async fn ingest_checks_the_token_and_stores_sanitized_signed_receipts() {
    let hash = format!("acme:{}", sha256_hex(b"s3cret-ingest"));
    let worker = worker_with(Repo::default(), &[&hash]).await;
    for token in [None, Some("wrong")] {
        let (status, _) = worker.ingest(token, &batch()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let mut extra = batch();
    extra["receipts"][0]["arguments"] = json!({"content": "raw"});
    let (status, _) = worker.ingest(Some("s3cret-ingest"), &extra).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = worker.ingest(Some("s3cret-ingest"), &batch()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["accepted"], 1);

    let (_, simulated) = worker
        .post("/v1/simulate", r#"{"scenario": "rug_pull"}"#.into())
        .await;
    let key = PublicKey::from_hex(simulated["public_key"].as_str().unwrap()).unwrap();
    let chain = verify_chain(
        &worker.data.path().join("ingest.db"),
        &KeyRing::new(key),
        body["head_hash"].as_str(),
    )
    .unwrap();
    let event = &chain[0].body.event;
    assert_eq!(event.client_id, "acme/ci:gh-actions");
    assert!(event.detail.contains("[REDACTED]"), "{}", event.detail);
    assert!(!event.detail.contains('\u{202E}'));
}

#[tokio::test]
async fn the_short_fixture_names_scan_the_same_samples() {
    let worker = worker().await;
    for (short, full) in [
        ("poisoned-mcp", "vulnerable-mcp-server"),
        ("hardened-mcp", "hardened-mcp-server"),
    ] {
        let (status, aliased) = worker
            .get(&format!("/v1/scans/tenon-fixtures/{short}"))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (_, original) = worker
            .get(&format!("/v1/scans/tenon-fixtures/{full}"))
            .await;
        assert_eq!(aliased["repo"], short);
        assert_eq!(aliased["findings"], original["findings"]);
    }
}

#[tokio::test]
async fn an_optional_lookup_answers_null_instead_of_404() {
    let worker = worker().await;
    let (status, body) = worker.get("/v1/scans/octo/unseen?optional=true").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, Value::Null);
}

async fn start(github_base: &str, token: Option<&str>, cache: &std::path::Path) -> Worker {
    let data = tempfile::tempdir().unwrap();
    let state = AppState::new(Settings {
        github: GitHub::with_bases(github_base, github_base, token.map(str::to_string)).unwrap(),
        data_dir: data.path().to_path_buf(),
        cache_path: cache.to_path_buf(),
        ingest_tokens: Vec::new(),
        origins: DEFAULT_ORIGINS.map(String::from).to_vec(),
        allowed_hosts: Vec::new(),
        operator_token: Some("operator".into()),
        public_bind: false,
        trust_proxy: TrustProxy::Off,
        limits: Limits::default(),
    })
    .unwrap();
    Worker {
        base: serve(app(state)).await,
        client: Client::new(),
        data,
    }
}

fn listed(body: &Value) -> Vec<String> {
    body["scans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            format!(
                "{}/{}",
                s["owner"].as_str().unwrap(),
                s["repo"].as_str().unwrap()
            )
        })
        .collect()
}

#[tokio::test]
async fn a_scan_survives_a_restart_and_is_listed() {
    let (github_base, _) = github(repo(&[(".mcp.json", AGENT_CONFIG)])).await;
    let store = tempfile::tempdir().unwrap();
    let cache = store.path().join("nested/cache.db");
    let first = start(&github_base, None, &cache).await;
    first.scan("octo/hello").await;
    drop(first);

    let second = start(&github_base, None, &cache).await;
    let (status, payload) = second.get("/v1/scans/Octo/Hello").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["repo"], "hello");

    let (status, body) = second.get("/v1/scans").await;
    assert_eq!(status, StatusCode::OK);
    let names = listed(&body);
    assert_eq!(names[0], "octo/hello", "{names:?}");
    for fixture in [
        "poisoned-mcp",
        "hardened-mcp",
        "agent-config",
        "python-agent",
    ] {
        assert!(
            names.contains(&format!("tenon-fixtures/{fixture}")),
            "{names:?}"
        );
    }
    let row = &body["scans"][0];
    for field in [
        "grade",
        "score",
        "trifecta",
        "partial",
        "findings",
        "scanned_at_ms",
    ] {
        assert!(!row[field].is_null(), "{field}: {row}");
    }
}

#[tokio::test]
async fn a_repository_not_confirmed_public_is_never_listed() {
    // The stand-in has no repository metadata, so visibility cannot be confirmed.
    let (github_base, _) = github(repo(&[(".mcp.json", AGENT_CONFIG)])).await;
    let store = tempfile::tempdir().unwrap();
    let worker = start(&github_base, Some("token"), &store.path().join("c.db")).await;
    worker.scan("octo/secret").await;
    let (_, body) = worker.get("/v1/scans").await;
    assert!(
        !listed(&body).contains(&"octo/secret".to_string()),
        "{body}"
    );
    // Only the operator may read it back.
    let (status, _) = worker.get("/v1/scans/octo/secret").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let response = worker
        .client
        .get(format!("{}/v1/scans/octo/secret", worker.base))
        .bearer_auth("operator")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_demo_attestation_is_a_fresh_verified_handshake() {
    let worker = worker().await;
    let (status, first) = worker.get("/v1/attest/demo").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let phases: Vec<&str> = first["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["phase"].as_str().unwrap())
        .collect();
    assert_eq!(phases, ["SYN", "SYN-ACK", "ACK"]);
    let tools = first["lock"]["tools"].as_object().unwrap();
    let hashes: std::collections::BTreeMap<&String, &str> = tools
        .iter()
        .map(|(name, tool)| (name, tool["hash"].as_str().unwrap()))
        .collect();
    let digest = sha256_hex(serde_json::to_string(&hashes).unwrap().as_bytes());
    assert_eq!(first["lock_hash"], digest.as_str());
    let (_, second) = worker.get("/v1/attest/demo").await;
    assert_ne!(first["session_id"], second["session_id"]);
}
