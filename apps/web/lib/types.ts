// The shapes tenon-worker returns.

export type Severity = "critical" | "high" | "medium" | "low";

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

export interface Report {
  findings: Finding[];
  score: number;
  grade: string;
  warnings: string[];
}

export interface ScanPayload extends Report {
  owner: string;
  repo: string;
  source: "github" | "fixture";
  duration_ms: number;
  total_repo_files: number;
  files_scanned: number;
  partial: boolean;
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
