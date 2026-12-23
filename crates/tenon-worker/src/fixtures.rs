//! The sample repositories compiled into the worker, so the product can be
//! tried without GitHub.

use tenon_scanner::SourceFile;

pub const OWNER: &str = "tenon-fixtures";

macro_rules! fixture {
    ($name:literal, [$($path:literal),+]) => {
        (
            $name,
            &[$((
                $path,
                include_str!(concat!("../../../tests/fixtures/", $name, "/", $path)),
            )),+],
        )
    };
}

type Fixture = (&'static str, &'static [(&'static str, &'static str)]);

const FIXTURES: &[Fixture] = &[
    fixture!(
        "vulnerable-mcp-server",
        [".mcp.json", "package.json", "src/server.ts"]
    ),
    fixture!("hardened-mcp-server", ["package.json", "src/server.ts"]),
    fixture!("agent-config", [".claude/settings.json", ".mcp.json"]),
    fixture!("python-agent", ["agent.py"]),
];

/// Short names for the attacked sample and its fixed twin.
const ALIASES: [(&str, &str); 2] = [
    ("poisoned-mcp", "vulnerable-mcp-server"),
    ("hardened-mcp", "hardened-mcp-server"),
];

pub fn files(name: &str) -> Option<Vec<SourceFile>> {
    let name = ALIASES
        .iter()
        .find(|(short, _)| *short == name)
        .map_or(name, |(_, full)| full);
    let (_, files) = FIXTURES.iter().find(|(known, _)| *known == name)?;
    Some(
        files
            .iter()
            .map(|(path, content)| SourceFile::new(*path, *content))
            .collect(),
    )
}
