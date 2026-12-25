//! Whether a file is really part of an MCP server or an agent. Only import
//! statements and SDK calls count, never a mere mention in a string.

use std::sync::LazyLock;

use regex::Regex;

static MCP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?m)^\s*(?:import\b[^\n]*|export\b[^\n]*\bfrom\s*|\}\s*from\s*|(?:const|let|var)\b[^\n]*\brequire\()"#,
        r#"["'](?:@modelcontextprotocol/|fastmcp|@fastmcp/|mcp-framework)"#,
        r#"|^\s*(?:from\s+(?:mcp|fastmcp)\b|import\s+(?:mcp|fastmcp)\b)"#,
        r#"|^\s*(?:\w+\s+)?"github\.com/(?:mark3labs/mcp-go|modelcontextprotocol/go-sdk)"#,
        r#"|^\s*use\s+rmcp\b"#,
        r#"|\bnew\s+(?:McpServer|FastMCP)\s*\(|\bFastMCP\s*\(|@mcp\.tool\b"#,
    ))
    .expect("static regex")
});

static LLM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?m)(?:\bfrom\s*|\brequire\(\s*|^\s*import\s*)["'](?:@anthropic-ai/|openai|ai["']|@ai-sdk/|@langchain/|langchain)"#,
        r#"|^\s*(?:from|import)\s+(?:anthropic|openai|langchain\w*|langgraph|llama_index|crewai|autogen)\b"#,
    ))
    .expect("static regex")
});

static CLIENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?m)^\s*(?:import\b[^\n]*|\}\s*from\s*|(?:const|let|var)\b[^\n]*\brequire\()"#,
        r#"["']@modelcontextprotocol/(?:sdk/)?client\b"#,
    ))
    .expect("static regex")
});

static SERVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"["']@modelcontextprotocol/(?:sdk/)?server\b|["'](?:fastmcp|@fastmcp/|mcp-framework)"#,
        r#"|\bnew\s+(?:McpServer|Server|FastMCP)\s*\("#,
    ))
    .expect("static regex")
});

/// A JavaScript program that imports the MCP client and nothing that serves or
/// drives a model, such as a smoke test.
pub fn is_mcp_client_only(no_comments: &str) -> bool {
    CLIENT.is_match(no_comments) && !SERVER.is_match(no_comments) && !LLM.is_match(no_comments)
}

pub fn is_mcp(no_comments: &str) -> bool {
    MCP.is_match(no_comments)
}

/// MCP servers and LLM applications.
pub fn is_agent(no_comments: &str) -> bool {
    is_mcp(no_comments) || LLM.is_match(no_comments)
}
