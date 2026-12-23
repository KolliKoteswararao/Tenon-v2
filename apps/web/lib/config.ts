export const WORKER_URL = process.env.NEXT_PUBLIC_TENON_WORKER_URL ?? "http://127.0.0.1:8788";

export const FIXTURE_OWNER = "tenon-fixtures";
export const FIXTURES = [
  "vulnerable-mcp-server",
  "hardened-mcp-server",
  "agent-config",
  "python-agent",
] as const;
