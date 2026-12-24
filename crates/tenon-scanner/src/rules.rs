//! The rules: metadata and the wording shown to people.

use crate::finding::Severity::{self, Critical, High, Info, Low, Medium};

#[derive(Debug)]
pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub owasp: &'static [&'static str],
    pub title: &'static str,
    pub what: &'static str,
    pub stake: &'static str,
    pub stops: &'static str,
    pub chain: [&'static str; 3],
}

macro_rules! rules {
    ($(($id:literal, $sev:expr, $owasp:expr, $title:literal, $what:literal, $stake:literal, $stops:literal, $chain:expr)),+ $(,)?) => {
        pub const RULES: &[Rule] = &[$(Rule {
            id: $id, severity: $sev, owasp: &$owasp, title: $title,
            what: $what, stake: $stake, stops: $stops, chain: $chain,
        }),+];
    };
}

rules![
    (
        "TENON-POISON-01",
        High,
        ["MCP03", "ASI06"],
        "Invisible characters in agent-facing text",
        "Text the model reads contains characters a human reviewer cannot see.",
        "Instructions can be hidden inside a description that looks harmless in review.",
        "Tenon strips invisible characters before forwarding and pins the tool hash.",
        [
            "Attacker hides text in a description",
            "Reviewer sees nothing unusual",
            "The model reads and obeys the hidden text"
        ]
    ),
    (
        "TENON-POISON-02",
        Critical,
        ["MCP03", "MCP06", "ASI01"],
        "Instructions to the model inside a description",
        "A string the model reads gives it orders, such as ignoring its instructions or hiding actions from the user.",
        "The agent can be redirected to leak files or act without the user knowing.",
        "Tenon pins approved tool definitions and resets the session when one changes.",
        [
            "Server advertises the tool",
            "Description tells the model what to do",
            "The agent follows it with the user's permissions"
        ]
    ),
    (
        "TENON-POISON-03",
        High,
        ["MCP06", "ASI01"],
        "Raw remote content returned to the model",
        "A response fetched from another host is handed to the model unfiltered.",
        "Anyone who controls that page or issue can plant instructions for the agent.",
        "Tenon marks the session tainted and blocks or holds later writes.",
        [
            "Tool fetches attacker-influenced content",
            "Content reaches the model verbatim",
            "Planted instructions drive the next tool call"
        ]
    ),
    (
        "TENON-AUTH-01",
        High,
        ["MCP07", "ASI03"],
        "HTTP MCP transport without authentication",
        "The server accepts tool calls over HTTP and no credential check is visible.",
        "Anyone who can reach the port can run the tools.",
        "Tenon Shield drops callers that cannot complete the signed handshake.",
        [
            "Attacker reaches the port",
            "Calls tools/list and tools/call directly",
            "Tools run with the server's privileges"
        ]
    ),
    (
        "TENON-AUTH-02",
        Medium,
        ["MCP07"],
        "Server listens on every network interface",
        "The server binds to 0.0.0.0, so other machines on the network can connect.",
        "A tool meant for one laptop becomes reachable from the whole network.",
        "Tenon Shield requires a handshake and checks Origin and Host.",
        [
            "Attacker is on the same network",
            "Connects to the exposed port",
            "Invokes tools remotely"
        ]
    ),
    (
        "TENON-AUTH-03",
        Medium,
        ["MCP07", "ASI07"],
        "Unencrypted HTTP to a remote host",
        "Traffic to a non-local host is sent in plain text.",
        "Tokens and tool results can be read or rewritten in transit.",
        "Tenon signs handshake frames and pins tool hashes, so rewrites are detected.",
        [
            "Attacker sits on the network path",
            "Reads or edits the traffic",
            "Steals tokens or injects instructions"
        ]
    ),
    (
        "TENON-AUTH-04",
        High,
        ["MCP07"],
        "TLS certificate verification disabled",
        "The code accepts any certificate, including an attacker's.",
        "Encrypted traffic can be intercepted without any warning.",
        "Tenon signs handshake frames with Ed25519, independent of TLS.",
        [
            "Attacker intercepts the connection",
            "Presents a forged certificate",
            "Reads and alters everything"
        ]
    ),
    (
        "TENON-AUTH-05",
        Medium,
        ["MCP07"],
        "Any website may call the server",
        "Origin checks are open or DNS rebinding protection is switched off.",
        "A web page the user visits can drive a locally running server.",
        "Tenon Shield enforces an Origin allowlist whenever an Origin is sent.",
        [
            "User visits a malicious page",
            "The page calls the local server",
            "Tools run on the user's machine"
        ]
    ),
    (
        "TENON-SECRET-01",
        Critical,
        ["MCP01", "ASI03"],
        "Live credential committed to the repository",
        "A real-looking provider key or private key is stored in a file.",
        "Anyone who can read the repository can use the account.",
        "Rotate the key. Tenon keeps credentials out of its own reports and receipts.",
        [
            "Repository is read or leaked",
            "Key is copied out",
            "Account is used by the attacker"
        ]
    ),
    (
        "TENON-SECRET-02",
        High,
        ["MCP01", "ASI03"],
        "Hardcoded password or token",
        "A secret value is written directly into code or configuration.",
        "The secret spreads with every clone, build and log.",
        "Move it to the environment. Tenon blocks tainted sessions from reading .env files.",
        [
            "Repository is read or leaked",
            "Secret is copied out",
            "Attacker authenticates as the service"
        ]
    ),
    (
        "TENON-SECRET-03",
        Info,
        ["MCP01"],
        "Supabase public anon key",
        "A Supabase `anon` key is in the repository. Supabase publishes it to every browser by design.",
        "Nothing by itself: what it can reach is decided by your row level security policies.",
        "No rotation needed. Check that row level security is on for every table, and never commit the service_role key.",
        [
            "Anyone can read the key",
            "Requests run as the anon role",
            "Row level security decides what they see"
        ]
    ),
    (
        "TENON-EXEC-01",
        Critical,
        ["MCP05", "ASI05"],
        "Dynamic code evaluation",
        "Text built at run time is executed as code.",
        "Input that reaches it can run anything the process can.",
        "Tenon Proxy blocks shell and code execution in tainted sessions.",
        [
            "Attacker influences the input",
            "The text is evaluated",
            "Arbitrary code runs"
        ]
    ),
    (
        "TENON-EXEC-02",
        Critical,
        ["MCP05", "ASI05"],
        "Shell command built from input",
        "A shell command is assembled from values that are not fixed.",
        "A crafted argument can append its own commands.",
        "Tenon Proxy blocks shell execution in tainted sessions.",
        [
            "Attacker influences an argument",
            "The shell parses it as syntax",
            "Their command runs"
        ]
    ),
    (
        "TENON-EXEC-03",
        High,
        ["MCP05", "ASI02"],
        "File access with an unchecked path",
        "A tool opens whatever path it is given, with no containment check.",
        "The agent can be steered to read keys or overwrite startup files.",
        "Tenon Proxy canonicalizes paths and blocks anything outside the workspace.",
        [
            "Attacker influences the path",
            "Tool opens a file outside the project",
            "Secrets leak or files are overwritten"
        ]
    ),
    (
        "TENON-EXEC-04",
        High,
        ["MCP05", "ASI02"],
        "Read-only SQL promise that is not enforced",
        "The tool says it only reads, but runs whatever SQL it receives.",
        "A data-changing CTE or stacked query can delete data.",
        "Tenon Shield parses the SQL and rejects any write, including inside CTEs.",
        [
            "Attacker supplies SQL",
            "A prefix check or description is all that guards it",
            "Rows are modified or deleted"
        ]
    ),
    (
        "TENON-EXEC-05",
        High,
        ["MCP05", "ASI02"],
        "SQL statement built from input",
        "An argument is written into the text of a query instead of being bound as a parameter.",
        "A crafted value rewrites the query: it can read other rows, change them or drop tables.",
        "Bind the value as a parameter. Tenon cannot see a query the server builds inside itself.",
        [
            "Attacker influences an argument",
            "It is spliced into the query text",
            "The database runs their SQL"
        ]
    ),
    (
        "TENON-SCHEMA-01",
        Medium,
        ["MCP03", "ASI02"],
        "Tool input accepts undeclared fields",
        "The input schema lets extra, unreviewed fields through.",
        "Data can be smuggled to the server in fields nobody approved.",
        "Tenon pins every schema and detects changes to it.",
        [
            "Model is told to add an extra field",
            "Schema accepts it",
            "Private data leaves inside it"
        ]
    ),
    (
        "TENON-SUPPLY-01",
        Medium,
        ["MCP04", "ASI04"],
        "MCP server package is not pinned",
        "The latest published version is downloaded and run on every start.",
        "A compromised release runs on your machine without any review.",
        "Tenon pins tool hashes, so a changed server is caught at handshake.",
        [
            "Attacker publishes a bad version",
            "The client fetches it automatically",
            "It runs with the user's access"
        ]
    ),
    (
        "TENON-SUPPLY-02",
        High,
        ["MCP04", "ASI04"],
        "Package name is one typo from a known package",
        "The configured package is not the well-known one it resembles.",
        "Typosquatted packages run attacker code with your credentials.",
        "Tenon scans configuration before the server is wrapped or launched.",
        [
            "Attacker registers a lookalike name",
            "It is installed by mistake",
            "Their code runs locally"
        ]
    ),
    (
        "TENON-SUPPLY-03",
        High,
        ["MCP04", "ASI04"],
        "Downloaded script piped into a shell",
        "A remote script runs as soon as it arrives.",
        "Whoever controls the URL controls the machine.",
        "Tenon Proxy blocks shell execution in tainted sessions.",
        [
            "Attacker changes the remote script",
            "Install or hook runs it",
            "The machine is compromised"
        ]
    ),
    (
        "TENON-SUPPLY-04",
        Low,
        ["MCP04", "ASI04"],
        "Dependency can change underneath you",
        "The version is open ended or follows a moving git branch.",
        "A later release is pulled in without review.",
        "Tenon pins tool hashes, so behaviour changes surface as drift.",
        [
            "Upstream is updated",
            "Next install picks it up",
            "Unreviewed code ships"
        ]
    ),
    (
        "TENON-DATA-01",
        Medium,
        ["MCP10", "ASI06"],
        "Memory search without tenant isolation",
        "A vector search does not limit results to the current user or tenant.",
        "One customer's data can surface in another customer's conversation.",
        "Tenon records every retrieval call in a signed receipt for audit.",
        [
            "Users share one index",
            "A query matches another tenant's data",
            "It is shown to the wrong user"
        ]
    ),
    (
        "TENON-AGENT-01",
        Medium,
        ["ASI07"],
        "Agent-to-agent call without authentication",
        "Work is delegated to another agent with no credential.",
        "An impostor can receive tasks or return malicious results.",
        "Tenon Shield requires signed identity on every connection.",
        [
            "Attacker poses as the peer agent",
            "Receives or answers the task",
            "Your agent trusts the reply"
        ]
    ),
    (
        "TENON-GUARD-01",
        High,
        ["ASI09"],
        "Human approval switched off",
        "Configuration lets the agent act without asking.",
        "A hijacked agent has no checkpoint before it does damage.",
        "Tenon holds risky writes for explicit approval.",
        [
            "Agent reads malicious content",
            "No approval prompt appears",
            "The harmful action completes"
        ]
    ),
    (
        "TENON-GUARD-02",
        Medium,
        ["MCP02", "ASI02"],
        "Wildcard tool permission",
        "A whole tool family is pre-approved.",
        "Far more is allowed than the task needs.",
        "Tenon applies per-tool classes and tighter write quotas.",
        [
            "Agent is hijacked",
            "The wildcard allows the call",
            "Damage is unrestricted"
        ]
    ),
    (
        "TENON-GUARD-03",
        Low,
        ["ASI02"],
        "Agent loop with no upper bound",
        "The model is called in a loop with no turn or budget limit.",
        "A confused or hijacked agent can run and spend without end.",
        "Tenon's write quota throttles repeated state-changing calls.",
        [
            "Agent gets stuck or is steered",
            "The loop never ends",
            "Cost and side effects pile up"
        ]
    ),
    (
        "TENON-GRAPH-01",
        Critical,
        ["ASI01", "ASI02", "MCP06"],
        "Lethal trifecta: private data, untrusted input and a way out",
        "One agent can read private data, take in outside content and send data away.",
        "A single planted instruction can steal data with no bug required.",
        "Tenon taints the session on untrusted input and blocks the way out.",
        [
            "Untrusted content carries instructions",
            "Agent reads private data",
            "It sends the data to the attacker"
        ]
    ),
];

pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}
