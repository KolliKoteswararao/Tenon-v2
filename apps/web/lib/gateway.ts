// What `tenon proxy` sends over its local bridge, folded into what the dashboard
// shows. Pure, so every transition can be tested without a socket.

export type Taint = "CLEAN" | "TAINTED";
export type Outcome = "ALLOW" | "BLOCK" | "HOLD" | "RST";

interface Base {
  session_id?: string;
  server?: string;
  taint?: Taint;
  timestamp_ms?: number;
}

export interface DecisionEvent extends Base {
  type: "decision";
  /** How reversible the call is, when lanes are on. */
  lane?: "L0" | "L1" | "L2" | "L3";
  tool: string | null;
  decision: Outcome;
  reason: string;
  mode: "audit" | "enforce";
  receipt_hash?: string;
}

export interface HoldEvent extends Base {
  type: "hold";
  request_id: string;
  tool: string;
  reason: string;
  lane?: "L0" | "L1" | "L2" | "L3";
  /** The complete arguments and change. Never shortened. */
  diff: string;
}

export interface Resolved {
  type: "hold_resolved";
  request_id: string;
  outcome: "approved" | "killed" | "timed_out" | "abandoned";
}

export type GatewayEvent =
  | DecisionEvent
  | HoldEvent
  | Resolved
  | (Base & { type: "taint" })
  | (Base & { type: "drift"; reason: string })
  /** The undo log changed: a call was committed, or one was undone. */
  | (Base & { type: "recourse" })
  | (Base & { type: "undo" });

export interface Session {
  id: string;
  server: string;
  taint: Taint;
  reset: boolean;
  calls: number;
  lastSeenMs: number;
}

type Listed = Exclude<GatewayEvent, Resolved | HoldEvent | { type: "recourse" } | { type: "undo" }>;
export type FeedItem = Listed & { key: number };

export interface Gateway {
  feed: FeedItem[];
  holds: HoldEvent[];
  sessions: Session[];
  next: number;
  /** Goes up whenever the undo log changes, so that it is read again. */
  ledger: number;
}

export const EMPTY: Gateway = { feed: [], holds: [], sessions: [], next: 0, ledger: 0 };

/** The newest events kept on screen. Signed receipts on disk keep all of them. */
export const FEED_LIMIT = 300;

const TYPES = new Set([
  "decision",
  "taint",
  "drift",
  "hold",
  "hold_resolved",
  "recourse",
  "undo",
]);

/** `null` for anything this dashboard does not understand. */
export function parseEvent(text: string): GatewayEvent | null {
  try {
    const value = JSON.parse(text) as { type?: unknown; request_id?: unknown };
    if (typeof value?.type !== "string" || !TYPES.has(value.type)) return null;
    if (value.type.startsWith("hold") && typeof value.request_id !== "string") return null;
    return value as GatewayEvent;
  } catch {
    return null;
  }
}

function touch(sessions: Session[], event: Base, change: Partial<Session>): Session[] {
  if (!event.session_id) return sessions;
  const found = sessions.find((s) => s.id === event.session_id);
  const session: Session = {
    id: event.session_id,
    server: event.server ?? found?.server ?? "server",
    // Taint never goes back within a session.
    taint: found?.taint === "TAINTED" ? "TAINTED" : (event.taint ?? "CLEAN"),
    reset: found?.reset ?? false,
    calls: (found?.calls ?? 0) + (change.calls ?? 0),
    lastSeenMs: event.timestamp_ms ?? found?.lastSeenMs ?? 0,
  };
  if (change.reset) session.reset = true;
  return [session, ...sessions.filter((s) => s.id !== session.id)];
}

export function reduce(state: Gateway, event: GatewayEvent): Gateway {
  if (event.type === "hold_resolved") {
    return { ...state, holds: state.holds.filter((h) => h.request_id !== event.request_id) };
  }
  if (event.type === "hold") {
    // Pending holds are replayed to a reconnecting watcher.
    if (state.holds.some((h) => h.request_id === event.request_id)) return state;
    return {
      ...state,
      holds: [...state.holds, event],
      sessions: touch(state.sessions, event, {}),
    };
  }
  if (event.type === "recourse" || event.type === "undo") {
    return { ...state, ledger: state.ledger + 1 };
  }
  const call = event.type === "decision" && event.tool !== null && event.decision !== "HOLD";
  const reset = event.type === "decision" && event.decision === "RST";
  return {
    ...state,
    feed: [{ ...event, key: state.next }, ...state.feed].slice(0, FEED_LIMIT),
    sessions: touch(state.sessions, event, { calls: call ? 1 : 0, reset }),
    next: state.next + 1,
  };
}

/** Why a person is being asked, in words. */
export function whyHeld(hold: HoldEvent): string {
  return hold.taint === "TAINTED"
    ? "This session has read text an outsider could have written, and the agent now wants to make a change. Read the change below before answering: it may be what that text asked for."
    : "Tenon cannot take this call back, or cannot tell what it changes, so it waits for you. Read the change below before answering.";
}

/** The same event in words. The engineering facts are shown beside it. */
export function explain(event: FeedItem): string {
  if (event.type === "taint") {
    return "This session read text an outsider can write. From here on, risky calls are held or blocked.";
  }
  if (event.type === "drift") {
    return "The server's tools no longer match the approved lockfile.";
  }
  const tool = event.tool ?? "a request";
  const observed = event.reason.startsWith("audit, would");
  switch (event.decision) {
    case "ALLOW":
      if (observed) return `${tool} was let through only because the proxy is in audit mode.`;
      return event.reason === "approved once"
        ? `You approved ${tool}, once.`
        : `${tool} was allowed.`;
    case "BLOCK":
      return `${tool} was stopped. It never reached the server.`;
    case "HOLD":
      return `${tool} is waiting for a person to decide.`;
    case "RST":
      return "The session was reset. Nothing more reaches the server.";
  }
}
