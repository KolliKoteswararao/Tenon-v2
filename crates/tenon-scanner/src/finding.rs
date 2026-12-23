//! One finding, carrying the plain explanation and the engineering proof
//! together. Field names match the `findings` table.

use serde::Serialize;

/// Ordered from most to least serious.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    /// Worth knowing, costs nothing: a value that is public by design.
    Info,
}

impl Severity {
    pub fn deduction(self) -> u32 {
        match self {
            Self::Critical => 20,
            Self::High => 10,
            Self::Medium => 5,
            Self::Low => 2,
            Self::Info => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HumanSummary {
    pub what_happened: String,
    pub at_stake: String,
    pub how_tenon_stops: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub owasp_ids: Vec<&'static str>,
    pub title: &'static str,
    #[serde(rename = "file_path")]
    pub file: String,
    pub line: usize,
    pub column: usize,
    /// The offending line with any credential redacted.
    pub snippet: String,
    #[serde(rename = "human_summary_json")]
    pub human_summary: HumanSummary,
    /// Three steps: how it is reached, what the attacker does, the result.
    #[serde(rename = "exploit_chain_json")]
    pub exploit_chain: Vec<String>,
    /// Only offered when the change is mechanical and safe.
    pub unified_diff: Option<String>,
}
