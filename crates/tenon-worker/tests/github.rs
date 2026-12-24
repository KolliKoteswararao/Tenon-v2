mod common;

use std::sync::atomic::Ordering;

use common::{Repo, github, repo};
use tenon_worker::github::{GitHub, GitHubError, MAX_FILES, Snapshot};
use tenon_worker::repo::parse_github_repo;

async fn fetch(
    mock: Repo,
    token: Option<&str>,
) -> (Result<Snapshot, GitHubError>, std::sync::Arc<Repo>) {
    let (base, mock) = github(mock).await;
    let client = GitHub::with_bases(&base, &base, token.map(str::to_string)).unwrap();
    let target = parse_github_repo("octo/hello").unwrap();
    let result = client.fetch(&target, &|_| {}).await;
    (result, mock)
}

fn paths(snapshot: &Snapshot) -> Vec<&str> {
    snapshot.files.iter().map(|f| f.path.as_str()).collect()
}

#[tokio::test]
async fn one_tree_call_then_the_priority_files_survive_the_cap() {
    let mut files: Vec<(String, String)> = (0..400)
        .map(|i| (format!("a/filler{i:03}.ts"), "export const x = 1;\n".into()))
        .collect();
    let important = [
        "z/deep/er/.mcp.json",
        "z/.claude/settings.json",
        "z/.cursor/hooks.json",
        "z/tenon.toml",
        "z/package.json",
        "z/pyproject.toml",
        "z/deep/er/mcp_server.py",
        "z/hooks/pre.sh",
    ];
    files.extend(important.iter().map(|p| (p.to_string(), "{}".to_string())));
    let mock = Repo {
        files,
        ..Repo::default()
    };
    let (result, mock) = fetch(mock, None).await;
    let snapshot = result.unwrap();
    assert_eq!(snapshot.total_repo_files, 408);
    assert_eq!(snapshot.eligible_files, 408);
    assert_eq!(snapshot.files.len(), MAX_FILES);
    for path in important {
        assert!(paths(&snapshot).contains(&path), "{path} was cut");
    }
    let requests = mock.requests.lock().unwrap();
    let trees = requests
        .iter()
        .filter(|r| r.contains("/git/trees/"))
        .count();
    assert_eq!(trees, 1);
    assert!(requests[0].contains("/repos/octo/hello/git/trees/HEAD?recursive=1"));
    let peak = mock.peak.load(Ordering::SeqCst);
    assert!((2..=8).contains(&peak), "peak concurrency {peak}");
}

#[tokio::test]
async fn skips_what_can_never_be_scored() {
    let big = "x".repeat(1_000_001);
    let mock = repo(&[
        ("src/server.ts", "export {}"),
        ("tests/a.ts", "eval(x)"),
        ("node_modules/p/index.js", "x"),
        ("logo.png", "x"),
        ("package-lock.json", "{}"),
        ("src/generated.ts", &big),
    ]);
    let (result, _) = fetch(mock, None).await;
    let snapshot = result.unwrap();
    assert_eq!(paths(&snapshot), ["src/server.ts"]);
    assert_eq!(snapshot.total_repo_files, 6);
    assert_eq!(snapshot.non_production_files, 1);
    assert_eq!(snapshot.oversized, ["src/generated.ts"]);
}

#[tokio::test]
async fn the_token_selects_the_blob_api() {
    let (result, mock) = fetch(repo(&[("src/a.ts", "export {}")]), Some("t0ken")).await;
    assert_eq!(result.unwrap().files[0].content, "export {}");
    assert!(mock.requests.lock().unwrap()[1].contains("/git/blobs/0"));
    assert!(
        mock.authorization
            .lock()
            .unwrap()
            .iter()
            .all(|a| a.as_deref() == Some("Bearer t0ken"))
    );
}

#[tokio::test]
async fn a_missing_repository_is_a_404_that_says_so() {
    let mock = Repo {
        fail: Some((404, "Not Found", vec![])),
        ..Repo::default()
    };
    let (result, _) = fetch(mock, None).await;
    let error = result.unwrap_err();
    assert_eq!(error.status(), 404);
    assert_eq!(error.code(), "github_not_found");
    assert!(error.to_string().contains("octo/hello"), "{error}");
    assert!(error.to_string().contains("GITHUB_TOKEN"), "{error}");
}

#[tokio::test]
async fn rate_limit_and_plain_403_are_told_apart() {
    let limited = Repo {
        fail: Some((
            403,
            "API rate limit exceeded for 1.2.3.4",
            vec![
                ("x-ratelimit-remaining", "0"),
                ("x-ratelimit-reset", "1900000000"),
            ],
        )),
        ..Repo::default()
    };
    let error = fetch(limited, None).await.0.unwrap_err();
    assert_eq!((error.status(), error.code()), (403, "github_rate_limited"));
    assert_eq!(error.reset_epoch_s(), Some(1_900_000_000));
    assert!(error.to_string().contains("rate limit"), "{error}");

    let blocked = Repo {
        fail: Some((403, "Repository access blocked", vec![])),
        ..Repo::default()
    };
    let error = fetch(blocked, None).await.0.unwrap_err();
    assert_eq!((error.status(), error.code()), (403, "github_forbidden"));
    assert!(error.to_string().contains("Repository access blocked"));
}

#[tokio::test]
async fn public_only_takes_file_bodies_from_the_raw_host_without_the_token() {
    let files = [
        ("src/a.ts", "export const a = 1;"),
        ("lib/b.ts", "export {}"),
    ];
    let (api, api_mock) = github(Repo {
        metadata: vec![r#"{"private": false}"#],
        ..repo(&files)
    })
    .await;
    let (raw, raw_mock) = github(repo(&files)).await;
    let client = GitHub::with_bases(&api, &raw, Some("t0ken".into()))
        .unwrap()
        .public_only(true);
    let target = parse_github_repo("octo/hello").unwrap();
    let snapshot = client.fetch(&target, &|_| {}).await.unwrap();

    assert_eq!(snapshot.files.len(), 2);
    // The API is asked for the metadata and the listing, and nothing else.
    assert_eq!(
        *api_mock.requests.lock().unwrap(),
        [
            "/repos/octo/hello",
            "/repos/octo/hello/git/trees/HEAD?recursive=1"
        ]
    );
    let mut downloads = raw_mock.requests.lock().unwrap().clone();
    downloads.sort();
    assert_eq!(
        downloads,
        ["/octo/hello/HEAD/lib/b.ts", "/octo/hello/HEAD/src/a.ts"]
    );
    let sent = raw_mock.authorization.lock().unwrap();
    assert!(sent.iter().all(Option::is_none), "{sent:?}");
}

#[tokio::test]
async fn an_error_never_repeats_the_token() {
    for status in [403, 422] {
        let mock = Repo {
            fail: Some((
                status,
                "bad credential s3cret-t0ken for this request",
                vec![],
            )),
            ..Repo::default()
        };
        let error = fetch(mock, Some("s3cret-t0ken")).await.0.unwrap_err();
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("s3cret-t0ken"), "{shown}");
        assert!(shown.contains("bad credential [redacted]"), "{shown}");
    }
    // A token that cannot be a header is not quoted either.
    let error = fetch(Repo::default(), Some("s3cret\nt0ken"))
        .await
        .0
        .unwrap_err();
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("s3cret"), "{shown}");
}

#[tokio::test]
async fn a_failed_download_fails_the_scan_instead_of_shrinking_it() {
    let mock = Repo {
        fail_blobs: true,
        ..repo(&[("src/a.ts", "export {}")])
    };
    let error = fetch(mock, Some("t")).await.0.unwrap_err();
    assert_eq!(error.code(), "github_rate_limited");
}
