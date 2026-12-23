// The shapes tenon-worker returns.

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  rule_id: string;
  severity: Severity;
  owasp_ids: string[];
  title: string;
  file_path: string;
  line: number;
  column: number;
  snippet: string;
  human_summary_json: { what_happened: string; at_stake: string; how_tenon_stops: string };
  exploit_chain_json: string[];
  unified_diff: string | null;
}

export type TileStatus = "PASSING" | "WARNING" | "FAILING" | "RUNTIME_ONLY";

export interface Tile {
  id: string;
  name: string;
  status: TileStatus;
  findings: number;
  note: string | null;
}

export interface Matrix {
  tiles: Tile[];
  passing: number;
  warnings: number;
  failing: number;
  runtime_only: number;
}

export interface GraphNode {
  id: string;
  label: string;
  kind: "tool" | "server" | "capability" | "agent";
  file: string | null;
  line: number | null;
}

export interface Graph {
  trifecta: boolean;
  nodes: GraphNode[];
  edges: { from: string; to: string }[];
}

export interface Report {
  findings: Finding[];
  score: number;
  grade: string;
  warnings: string[];
  owasp_matrix: Matrix;
  graph: Graph;
}

export interface ScanPayload extends Report {
  owner: string;
  repo: string;
  source: "github" | "fixture";
  duration_ms: number;
  total_repo_files: number;
  files_scanned: number;
  partial: boolean;
  /** `mcp-lock.json` as an object; null without MCP tools or servers. */
  lock: Record<string, unknown> | null;
  /** Null until tool definitions are pinned. */
  lock_hash: string | null;
  policy_toml: string;
}

export interface ConfigAudit extends Report {
  wrapped_servers: string[];
  wrapped_mcp_json: string;
  tenon_toml: string;
  mcp_lock_json: string | null;
}

export type ScenarioId = "rug_pull" | "poisoned_issue" | "rogue_client" | "fake_read_only_sql";
export type Actor = "model" | "proxy" | "shield" | "server" | "attacker";
export type Decision = "ALLOW" | "BLOCK" | "HOLD" | "RST";

export interface Step {
  index: number;
  from: Actor;
  to: Actor;
  title: string;
  narration: string;
  status: "pass" | "warn" | "block";
  wire: {
    phase: string;
    headers: Record<string, string>;
    frame: unknown;
    payload: unknown;
    seq: number | null;
    taint_state: "CLEAN" | "TAINTED";
    decision: Decision | null;
    detail: string | null;
    receipt: { seq: number; hash: string } | null;
  };
}

export interface Scenario {
  id: ScenarioId;
  title: string;
  attack: string;
  outcome: string;
  blocked_by: "client_proxy" | "server_shield";
  steps: Step[];
}
