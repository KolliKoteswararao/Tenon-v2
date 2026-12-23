use tenon_worker::repo::{RepoRef, parse_github_repo};

fn parsed(input: &str) -> (String, String, Option<String>) {
    let RepoRef {
        owner,
        repo,
        git_ref,
        ..
    } = parse_github_repo(input).unwrap_or_else(|e| panic!("{input}: {e}"));
    (owner, repo, git_ref)
}

#[test]
fn accepts_every_documented_form() {
    for input in [
        "https://github.com/octo/hello-mcp",
        "http://www.github.com/octo/hello-mcp/",
        "github.com/octo/hello-mcp",
        "octo/hello-mcp.git",
        "https://github.com/octo/hello-mcp.git",
        "  octo/hello-mcp  ",
        "https://github.com/octo/hello-mcp?tab=readme#top",
        "git@github.com:octo/hello-mcp.git",
    ] {
        assert_eq!(
            parsed(input),
            ("octo".into(), "hello-mcp".into(), None),
            "{input}"
        );
    }
}

#[test]
fn keeps_the_ref_of_a_tree_or_blob_url() {
    let (_, _, git_ref) = parsed("https://github.com/octo/hello/tree/dev");
    assert_eq!(git_ref.as_deref(), Some("dev"));
    let deep = parse_github_repo("github.com/octo/hello/blob/v1.2.0/src/server.ts").unwrap();
    assert_eq!(deep.git_ref.as_deref(), Some("v1.2.0"));
    assert_eq!(deep.subpath.as_deref(), Some("src/server.ts"));
}

#[test]
fn a_profile_alone_is_refused_with_a_clear_message() {
    for input in [
        "octocat",
        "https://github.com/octocat",
        "github.com/octocat/",
        "@octocat",
    ] {
        let message = parse_github_repo(input).unwrap_err().to_string();
        assert!(message.contains("profile"), "{input}: {message}");
        assert!(message.contains("owner/repo"), "{input}: {message}");
    }
}

#[test]
fn refuses_anything_that_is_not_one_github_repository() {
    for input in [
        "",
        "https://gitlab.com/octo/hello",
        "gitlab.com/octo",
        "https://github.com.evil.test/octo/hello",
        "https://token@github.com/octo/hello",
        "octo/..",
        "../etc",
        "octo/hel lo",
        "octo/hello/issues/3",
        "github.com/octo/hello/tree",
        "octo/hello/tree/../x",
        "file:///etc/passwd",
    ] {
        assert!(parse_github_repo(input).is_err(), "accepted {input:?}");
    }
}
