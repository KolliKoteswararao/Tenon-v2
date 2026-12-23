//! The 20-tile matrix: OWASP MCP Top 10 and Agentic (ASI) Top 10.

use serde::Serialize;

use crate::finding::{Finding, Severity};

/// Categories that only running traffic can prove. A static scan never marks
/// them as passing, but a finding that maps to one still shows on its tile.
const RUNTIME_ONLY: &[&str] = &["MCP08", "MCP09", "ASI08", "ASI10"];
const RUNTIME_NOTE: &str = "Enforced by Tenon Proxy/Shield";

const CATEGORIES: [(&str, &str); 20] = [
    ("MCP01", "Token Mismanagement & Secret Exposure"),
    ("MCP02", "Privilege Escalation via Scope Creep"),
    ("MCP03", "Tool Poisoning"),
    ("MCP04", "Supply Chain Attacks & Dependency Tampering"),
    ("MCP05", "Command Injection & Execution"),
    ("MCP06", "Intent Flow Subversion"),
    ("MCP07", "Insufficient Authentication & Authorization"),
    ("MCP08", "Lack of Audit and Telemetry"),
    ("MCP09", "Shadow MCP Servers"),
    ("MCP10", "Context Injection & Over-Sharing"),
    ("ASI01", "Agent Goal Hijack"),
    ("ASI02", "Tool Misuse & Exploitation"),
    ("ASI03", "Identity & Privilege Abuse"),
    ("ASI04", "Agentic Supply Chain Vulnerabilities"),
    ("ASI05", "Unexpected Code Execution"),
    ("ASI06", "Memory & Context Poisoning"),
    ("ASI07", "Insecure Inter-Agent Communication"),
    ("ASI08", "Cascading Failures"),
    ("ASI09", "Human-Agent Trust Exploitation"),
    ("ASI10", "Rogue Agents"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TileStatus {
    Passing,
    Warning,
    Failing,
    RuntimeOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tile {
    pub id: &'static str,
    pub name: &'static str,
    pub status: TileStatus,
    pub findings: usize,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Matrix {
    pub tiles: Vec<Tile>,
    pub passing: usize,
    pub warnings: usize,
    pub failing: usize,
    pub runtime_only: usize,
}

pub fn matrix(findings: &[Finding]) -> Matrix {
    let tiles: Vec<Tile> = CATEGORIES
        .iter()
        .map(|&(id, name)| {
            let hits: Vec<&Finding> = findings
                .iter()
                .filter(|f| f.owasp_ids.contains(&id))
                .collect();
            let serious = |f: &&Finding| matches!(f.severity, Severity::Critical | Severity::High);
            let runtime = hits.is_empty() && RUNTIME_ONLY.contains(&id);
            let status = if runtime {
                TileStatus::RuntimeOnly
            } else if hits.iter().any(serious) {
                TileStatus::Failing
            } else if hits.iter().all(|f| f.severity == Severity::Info) {
                TileStatus::Passing
            } else {
                TileStatus::Warning
            };
            Tile {
                id,
                name,
                status,
                // What is only information is not counted against a category.
                findings: hits.iter().filter(|f| f.severity != Severity::Info).count(),
                note: runtime.then(|| RUNTIME_NOTE.to_string()),
            }
        })
        .collect();
    let count = |status| tiles.iter().filter(|t| t.status == status).count();
    Matrix {
        passing: count(TileStatus::Passing),
        warnings: count(TileStatus::Warning),
        failing: count(TileStatus::Failing),
        runtime_only: count(TileStatus::RuntimeOnly),
        tiles,
    }
}
