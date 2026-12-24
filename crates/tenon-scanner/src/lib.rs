//! Deterministic static scanner for MCP servers, agent code and agent
//! configuration. No network I/O and no model calls.

pub mod config;
pub mod context;
pub mod detect;
pub mod finding;
pub mod graph;
pub mod lex;
pub mod owasp;
pub mod paths;
pub mod policy;
pub mod rules;
pub mod sarif;
pub mod scan;
mod scope;
pub mod secrets;
pub mod source;
mod sql;
pub mod tools;

pub use finding::{Finding, HumanSummary, Severity};
pub use scan::{ScanError, ScanReport, SourceFile, scan_dir, scan_files};
