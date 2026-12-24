// The undo log as the proxy reports it, and what the dashboard makes of it. Pure.

export interface Entry {
  receipt_id: string;
  timestamp_ms: number;
  session_id: string;
  server: string;
  tool: string;
  lane: "L0" | "L1" | "L2" | "L3";
  decision: "ALLOW" | "BLOCK" | "HOLD" | "RST" | "UNDO";
  /** `null` when nothing was snapshotted. */
  status: "PENDING" | "COMMITTED" | "ROLLED_BACK" | "FAILED" | "CONFLICT" | null;
  target: string | null;
  /** Undo would do something. */
  reversible: boolean;
}

export const LANES: Record<Entry["lane"], string> = {
  L0: "Read only",
  L1: "Local file change",
  L2: "External write with a declared inverse",
  L3: "Irreversible or unclassified",
};

/** The lane in words. A snapshot on an `L3` entry means taint put it there. */
export function laneName(entry: Entry): string {
  if (entry.lane !== "L3") return LANES[entry.lane];
  if (entry.decision === "HOLD") return "Needs approval";
  return entry.status === null ? LANES.L3 : "File change in a tainted session";
}

export type Standing =
  | "Reversible"
  | "Rolled Back"
  | "Conflict"
  | "Pending"
  | "Failed"
  | "Blocked"
  | "Held"
  | "Nothing to undo"
  | "Not reversible";

export function standing(entry: Entry): Standing {
  if (entry.status === "ROLLED_BACK") return "Rolled Back";
  if (entry.status === "CONFLICT") return "Conflict";
  if (entry.status === "PENDING") return "Pending";
  if (entry.status === "FAILED") return "Failed";
  if (entry.status === null) {
    if (entry.decision === "BLOCK") return "Blocked";
    if (entry.decision === "HOLD") return "Held";
    if (entry.lane === "L0") return "Nothing to undo";
  }
  return entry.reversible ? "Reversible" : "Not reversible";
}

export function canUndo(entry: Entry): boolean {
  return entry.reversible && (entry.status === "COMMITTED" || entry.status === "CONFLICT");
}

export function describe(entry: Entry): string {
  const { tool, target } = entry;
  if (entry.decision === "BLOCK") return `${tool} was stopped. It never reached the server.`;
  if (entry.decision === "HOLD") return `${tool} was held for a person to decide.`;
  if (entry.lane === "L0") return `${tool} only read.`;
  if (entry.lane === "L2") {
    return `${tool} wrote to an outside system. Undo makes the inverse call declared in tenon.toml.`;
  }
  // Only a snapshotted call names a target, whichever lane it ended in.
  if (target) {
    return `${tool} ${/delete|remove|unlink/.test(tool) ? "deleted" : "changed"} ${target}.`;
  }
  return `${tool} ran. Tenon has no way to take it back.`;
}

export interface Item {
  outcome: string;
  detail: string;
  target: string | null;
  expected_hash: string | null;
  current_hash: string | null;
}

export type Verdict =
  | { kind: "done" }
  | { kind: "conflict"; items: Item[] }
  | { kind: "failed"; message: string };

const DONE = new Set(["rolled_back", "already_rolled_back", "unchanged"]);

/** What an answer from `POST /undo` means to the person who clicked. */
export function verdict(status: number, body: unknown): Verdict {
  const { items, error } = (body ?? {}) as { items?: Item[]; error?: string };
  if (!items) return { kind: "failed", message: error ?? `The proxy answered ${status}.` };
  const conflicts = items.filter((item) => item.outcome === "conflict");
  if (conflicts.length > 0) return { kind: "conflict", items: conflicts };
  const problem = items.find((item) => !DONE.has(item.outcome));
  if (problem) return { kind: "failed", message: problem.detail || `Not undone: ${problem.outcome}.` };
  if (items.length === 0) return { kind: "failed", message: "There was nothing to undo." };
  return { kind: "done" };
}
