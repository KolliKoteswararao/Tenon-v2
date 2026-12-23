use tenon_proxy::paths::{PathViolation, Sandbox};

fn sandbox() -> (tempfile::TempDir, Sandbox) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    let sandbox = Sandbox::new(dir.path(), &["secrets".to_string()]).unwrap();
    (dir, sandbox)
}

#[test]
fn brand_new_files_inside_the_workspace_are_allowed() {
    let (dir, sandbox) = sandbox();
    let absolute = dir.path().join("src/new/deeper/file.ts");
    for path in [
        "src/new.ts",
        "brand/new/dir/file.ts",
        "./src/x.ts",
        absolute.to_str().unwrap(),
        ".env.example",
    ] {
        let resolved = sandbox
            .check(path)
            .unwrap_or_else(|e| panic!("{path}: {e}"));
        assert!(resolved.inside_workspace, "{path}");
    }
    // The verbatim form Windows canonicalisation produces is the same place.
    let canonical = dir.path().canonicalize().unwrap().join("src/v.ts");
    assert!(
        sandbox
            .check(canonical.to_str().unwrap())
            .unwrap()
            .inside_workspace
    );
}

#[test]
fn protected_locations_and_traversal_are_refused() {
    let (_dir, sandbox) = sandbox();
    for path in [
        ".env",
        "src/.ENV",
        ".env.production",
        "~/.ssh/id_rsa",
        "~/.aws/credentials",
        "~/.bashrc",
        "/home/u/.zshrc",
        ".git/hooks/pre-commit",
        r"repo\.git\hooks\x",
        "secrets/a",
    ] {
        assert!(
            matches!(sandbox.check(path), Err(PathViolation::Sensitive(_))),
            "{path}"
        );
    }
    for path in ["../x", "src/../../x", r"src\..\..\x", "file:///tmp/a/../b"] {
        assert!(
            matches!(sandbox.check(path), Err(PathViolation::Traversal(_))),
            "{path}"
        );
    }
    #[cfg(windows)]
    for path in [".env.", ".env ", ".env::$DATA", ".ssh./id"] {
        assert!(sandbox.check(path).is_err(), "{path}");
    }
}

#[test]
fn outside_the_workspace_is_reported() {
    let (_dir, sandbox) = sandbox();
    let other = tempfile::tempdir().unwrap();
    let path = other.path().join("new.txt");
    assert!(
        !sandbox
            .check(path.to_str().unwrap())
            .unwrap()
            .inside_workspace
    );
}

#[cfg(unix)]
#[test]
fn a_link_out_of_the_workspace_is_followed_before_judging() {
    let (dir, sandbox) = sandbox();
    let other = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(other.path(), dir.path().join("out")).unwrap();
    assert!(!sandbox.check("out/new.txt").unwrap().inside_workspace);
    std::os::unix::fs::symlink("/nonexistent/x", dir.path().join("dangling")).unwrap();
    assert!(sandbox.check("dangling").is_err());
}
