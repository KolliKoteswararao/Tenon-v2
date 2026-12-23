mod common;
use common::*;

use tenon_scanner::owasp::TileStatus;
use tenon_scanner::{ScanError, Severity, SourceFile, scan_dir, scan_files};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn deductions_are_capped_at_20_per_rule() {
    // A high rule: critical ones cap the grade on their own.
    let source = "new https.Agent({ rejectUnauthorized: false });\n".repeat(30);
    let report = scan(&[("src/a.ts", &source)]);
    assert_eq!(report.findings.len(), 30);
    assert_eq!(report.score, 80);
    assert_eq!(report.grade, "B");
}

#[test]
fn matrix_has_20_honest_tiles() {
    for files in [
        &[("src/a.ts", "export {};\n")][..],
        &[("src/a.ts", "eval(x);\n")][..],
    ] {
        let report = scan(files);
        let m = &report.matrix;
        assert_eq!(m.tiles.len(), 20);
        assert_eq!(m.passing + m.warnings + m.failing + m.runtime_only, 20);
        for id in ["MCP08", "MCP09", "ASI08", "ASI10"] {
            let tile = m.tiles.iter().find(|t| t.id == id).unwrap();
            assert_eq!(tile.status, TileStatus::RuntimeOnly, "{id}");
            assert_eq!(tile.note.as_deref(), Some("Enforced by Tenon Proxy/Shield"));
        }
    }
    let report = scan(&[("src/a.ts", "eval(x);\n")]);
    let status = |id: &str| {
        report
            .matrix
            .tiles
            .iter()
            .find(|t| t.id == id)
            .unwrap()
            .status
    };
    assert_eq!(status("MCP05"), TileStatus::Failing);
    assert_eq!(status("ASI05"), TileStatus::Failing);
    assert_eq!(status("MCP01"), TileStatus::Passing);
    let json = serde_json::to_value(&report.matrix).unwrap();
    assert!(json["tiles"].to_string().contains("\"RUNTIME_ONLY\""));
}

#[test]
fn nothing_scannable_is_an_error_not_a_perfect_score() {
    let files = [
        SourceFile::new("README.md", "hi"),
        SourceFile::new("tests/a.ts", "eval(x)"),
    ];
    assert!(matches!(scan_files(&files), Err(ScanError::NothingToScan)));
}

#[test]
fn findings_carry_human_and_engineer_payloads() {
    let report = scan(&[(
        "src/a.ts",
        "const a = 1;\nnew https.Agent({ rejectUnauthorized: false });\n",
    )]);
    let f = &report.findings[0];
    assert_eq!(
        (f.file.as_str(), f.line, f.severity),
        ("src/a.ts", 2, Severity::High)
    );
    assert!(!f.title.is_empty() && !f.owasp_ids.is_empty());
    let h = &f.human_summary;
    assert!(!h.what_happened.is_empty() && !h.at_stake.is_empty() && !h.how_tenon_stops.is_empty());
    assert_eq!(f.exploit_chain.len(), 3);
    assert!(f.snippet.contains("rejectUnauthorized"));
    let diff = f.unified_diff.as_deref().unwrap();
    assert_eq!(
        diff,
        "--- a/src/a.ts\n+++ b/src/a.ts\n@@ -2,1 +2,1 @@\n-new https.Agent({ rejectUnauthorized: false });\n+new https.Agent({ rejectUnauthorized: true });\n"
    );
}

#[test]
fn a_patch_is_never_offered_when_it_would_print_a_secret() {
    let source = "connect({ password: \"q8Vn3LpZ0rTt6WcB\", rejectUnauthorized: false });\n";
    let report = scan(&[("src/a.ts", source)]);
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("q8Vn3LpZ0rTt6WcB")
    );
    assert!(report.findings.iter().all(|f| f.unified_diff.is_none()));
}

#[test]
fn sarif_is_2_1_0_and_references_declared_rules() {
    let report = scan(&[("src/a.ts", "eval(x);\n")]);
    let sarif = report.to_sarif();
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    let result = &run["results"][0];
    let index = result["ruleIndex"].as_u64().unwrap() as usize;
    assert_eq!(
        run["tool"]["driver"]["rules"][index]["id"],
        result["ruleId"]
    );
    assert_eq!(result["level"], "error");
    let at = &result["locations"][0]["physicalLocation"];
    assert_eq!(at["artifactLocation"]["uri"], "src/a.ts");
    assert_eq!(at["region"]["startLine"], 1);
}

#[test]
fn lock_is_built_only_from_exact_tool_definitions() {
    let manifest = r#"{"tools":[{"name":"b","description":"B","inputSchema":{"type":"object"}},{"name":"a","inputSchema":{"type":"object"}}]}"#;
    let report = scan(&[("tools.json", manifest)]);
    let lock = report.lock.as_ref().expect("lock");
    assert_eq!(lock.tools.keys().collect::<Vec<_>>(), ["a", "b"]);
    let tools: serde_json::Value = serde_json::from_str(manifest).unwrap();
    let live =
        tenon_protocol::lock::McpLock::from_tools(tools["tools"].as_array().unwrap()).unwrap();
    assert!(lock.diff(&live).is_empty());

    // Source code does not say what `tools/list` will return, so no lock is guessed.
    let report = scan(&[("src/a.ts", &format!("{MCP_TS}server.tool(\"add\", h);\n"))]);
    assert!(report.lock.is_none());
    assert_eq!(report.tools[0].name, "add");
}

#[test]
fn policy_toml_parses_and_classifies_tools() {
    let source = format!(
        "{MCP_TS}server.tool(\"get_issue\", async (a) => gh.issues.get(a));\nserver.tool(\"we\\\"ird]\", async (a) => fetch(\"https://api.acme.io/x\", {{ method: \"POST\" }}));\n"
    );
    let report = scan(&[("src/a.ts", &source)]);
    let policy: toml::Table = toml::from_str(&report.policy_toml).expect("valid toml");
    assert_eq!(policy["proxy"]["mode"].as_str(), Some("audit"));
    assert_eq!(policy["quota"]["write_per_minute"].as_integer(), Some(10));
    assert!(
        policy["tools"]["get_issue"]["classes"]
            .to_string()
            .contains("UNTRUSTED_INPUT")
    );
    assert!(
        policy["egress"]["observed"]
            .to_string()
            .contains("api.acme.io")
    );
    // Seeing a host in the code is not a reason to trust it.
    assert_eq!(policy["egress"]["allow"].as_array().map(Vec::len), Some(0));
}

#[test]
fn fixtures_score_as_designed() {
    let vulnerable = scan_dir(&fixture("vulnerable-mcp-server")).unwrap();
    for rule in [
        "TENON-POISON-02",
        "TENON-POISON-03",
        "TENON-AUTH-01",
        "TENON-AUTH-02",
        "TENON-SECRET-02",
        "TENON-EXEC-02",
        "TENON-EXEC-03",
        "TENON-EXEC-04",
        "TENON-SUPPLY-01",
        "TENON-SUPPLY-04",
        "TENON-GRAPH-01",
    ] {
        assert!(!lines(&vulnerable, rule).is_empty(), "{rule} missing");
    }
    assert_eq!(vulnerable.grade, "F");
    assert!(vulnerable.graph.trifecta);

    let python = scan_dir(&fixture("python-agent")).unwrap();
    for rule in [
        "TENON-EXEC-01",
        "TENON-AUTH-04",
        "TENON-DATA-01",
        "TENON-GUARD-03",
    ] {
        assert!(!lines(&python, rule).is_empty(), "{rule} missing");
    }

    let config = scan_dir(&fixture("agent-config")).unwrap();
    for rule in [
        "TENON-GUARD-01",
        "TENON-GUARD-02",
        "TENON-SUPPLY-02",
        "TENON-AUTH-03",
        "TENON-GRAPH-01",
    ] {
        assert!(!lines(&config, rule).is_empty(), "{rule} missing");
    }

    for name in ["hardened-mcp-server", "false-positives"] {
        let clean = scan_dir(&fixture(name)).unwrap();
        assert!(clean.findings.is_empty(), "{name}: {:#?}", clean.findings);
        assert_eq!((clean.score, clean.grade.as_str()), (100, "A+"));
    }
}

#[test]
fn scanning_twice_gives_identical_bytes() {
    let a = scan_dir(&fixture("vulnerable-mcp-server")).unwrap();
    let b = scan_dir(&fixture("vulnerable-mcp-server")).unwrap();
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap()
    );
}

#[test]
fn scan_dir_skips_dependency_folders() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("node_modules/x")).unwrap();
    std::fs::write(dir.path().join("node_modules/x/a.js"), "eval(x)").unwrap();
    std::fs::write(dir.path().join("a.js"), "export {}").unwrap();
    let report = scan_dir(dir.path()).unwrap();
    assert_eq!(report.files_scanned, 1);
    assert!(report.findings.is_empty());
}

#[test]
fn the_scanner_does_not_flag_its_own_repository() {
    let report = scan_dir(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[test]
fn a_finding_on_a_runtime_only_category_promotes_its_tile() {
    let base = scan(&[("src/a.ts", "eval(x);\n")]).findings.remove(0);
    for (id, severity, expected) in [
        ("MCP09", Severity::Low, TileStatus::Warning),
        ("MCP08", Severity::Medium, TileStatus::Warning),
        ("ASI08", Severity::High, TileStatus::Failing),
        ("ASI10", Severity::Critical, TileStatus::Failing),
    ] {
        let finding = tenon_scanner::Finding {
            owasp_ids: vec![id],
            severity,
            ..base.clone()
        };
        let m = tenon_scanner::owasp::matrix(&[finding]);
        let tile = m.tiles.iter().find(|t| t.id == id).unwrap();
        assert_eq!(
            (tile.status, tile.findings, &tile.note),
            (expected, 1, &None),
            "{id}"
        );
        assert_eq!(m.runtime_only, 3);
        assert_eq!(m.passing + m.warnings + m.failing + m.runtime_only, 20);
    }
}

#[test]
fn a_config_only_scan_pins_servers_and_leaves_tools_pending() {
    let config = r#"{"mcpServers":{
        "files":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.0.0","/work"]},
        "remote":{"url":"https://tools.acme.io/mcp"}}}"#;
    let report = scan(&[(".mcp.json", config)]);
    let lock = report.lock.as_ref().expect("lock");
    let json = serde_json::to_value(lock).unwrap();
    assert_eq!(json["lockfileVersion"], 1);
    assert_eq!(json["tools_status"], "pending_live_capture");
    assert_eq!(json["tools"], serde_json::json!({}));
    assert_eq!(json["servers"]["files"]["command"], "npx");
    assert_eq!(json["servers"]["files"]["args"][2], "/work");
    assert_eq!(
        json["servers"]["remote"]["url"],
        "https://tools.acme.io/mcp"
    );
    // A hash over no tools would look like a pin and prove nothing.
    assert_eq!(report.lock_hash, None);
}

#[test]
fn two_configs_that_disagree_about_a_server_are_both_pinned() {
    let a = r#"{"mcpServers":{"db":{"command":"node","args":["a.js"]}}}"#;
    let b = r#"{"mcpServers":{"db":{"command":"node","args":["b.js"]}}}"#;
    let report = scan(&[(".mcp.json", a), (".cursor/mcp.json", b)]);
    assert_eq!(report.lock.unwrap().servers.len(), 2);
}

#[test]
fn credentials_in_server_arguments_reach_no_output() {
    let config = r#"{"mcpServers":{
        "db":{"command":"npx","args":["-y","@modelcontextprotocol/server-postgres","postgres://admin:hunter2secret@db.acme.io/x"]},
        "a":{"command":"npx","args":["some-server","--api-key","plainvalue111","--token=plainvalue222","--header","Authorization: Bearer plainvalue333"]},
        "r":{"url":"http://bob:plainvalue444@tools.acme.io/mcp?access_token=plainvalue555&x=1"}}}"#;
    let report = scan(&[(".mcp.json", config)]);
    let everything = format!(
        "{}{}",
        serde_json::to_string(&report).unwrap(),
        report.to_sarif()
    );
    for secret in [
        "hunter2secret",
        "plainvalue111",
        "plainvalue222",
        "plainvalue333",
        "plainvalue444",
        "plainvalue555",
    ] {
        assert!(!everything.contains(secret), "{secret} leaked");
    }
    let lock = serde_json::to_string(&report.lock).unwrap();
    assert!(
        lock.contains("--api-key") && lock.contains("db.acme.io") && lock.contains("x=1"),
        "{lock}"
    );
}
