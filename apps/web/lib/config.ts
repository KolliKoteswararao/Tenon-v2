export const WORKER_URL = process.env.NEXT_PUBLIC_TENON_WORKER_URL ?? "http://127.0.0.1:8788";

/** A public deployment: nothing here may act on, or reach, the visitor's machine. */
export const HOSTED = process.env.NEXT_PUBLIC_TENON_MODE === "hosted";

/** What to tell a person whose request never reached the worker. */
export const WORKER_DOWN = HOSTED
  ? `Could not reach tenon-worker at ${WORKER_URL}. Try again shortly.`
  : `Could not reach tenon-worker at ${WORKER_URL}. Start it with: cargo run -p tenon-worker`;

export const FIXTURE_OWNER = "tenon-fixtures";
export const FIXTURES = [
  "poisoned-mcp",
  "hardened-mcp",
  "agent-config",
  "python-agent",
] as const;
