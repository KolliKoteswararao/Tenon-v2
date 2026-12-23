#![allow(dead_code)]

use tenon_scanner::{ScanReport, SourceFile, scan_files};

pub const MCP_TS: &str = "import { McpServer } from \"@modelcontextprotocol/sdk/server/mcp.js\";\n";
pub const MCP_PY: &str = "from mcp.server.fastmcp import FastMCP\n";

pub fn scan(files: &[(&str, &str)]) -> ScanReport {
    let files: Vec<SourceFile> = files
        .iter()
        .map(|(path, content)| SourceFile::new(*path, *content))
        .collect();
    scan_files(&files).expect("scan")
}

pub fn lines(report: &ScanReport, rule: &str) -> Vec<usize> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id == rule)
        .map(|f| f.line)
        .collect()
}

#[track_caller]
pub fn fires(rule: &str, path: &str, content: &str) {
    let report = scan(&[(path, content)]);
    assert!(
        !lines(&report, rule).is_empty(),
        "{rule} should fire on {path}:\n{content}\ngot {:?}",
        report
            .findings
            .iter()
            .map(|f| (&f.rule_id, f.line))
            .collect::<Vec<_>>()
    );
}

#[track_caller]
pub fn silent(rule: &str, path: &str, content: &str) {
    let report = scan(&[(path, content)]);
    assert!(
        lines(&report, rule).is_empty(),
        "{rule} should be silent on {path}:\n{content}"
    );
}
