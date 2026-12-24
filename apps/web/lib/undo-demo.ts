// The homepage's undo preview: a made-up session that follows the rules of
// `tenon undo`. Newest first, and a file changed since the agent wrote it is
// refused unless forced. Pure; nothing is read, written or sent.

export interface AgentAction {
  receipt: string;
  tool: string;
  target: string;
  /** Taint made it `L3`; a person approved it, and it was snapshotted then. */
  held: boolean;
  /** SHA-256, shortened: what the call left, and what the file holds now. */
  afterHash: string;
  currentHash: string;
  /** The receipt its undo appends. */
  undoReceipt: string;
}

/** Oldest first. */
export const SESSION: readonly AgentAction[] = [
  {
    receipt: "7c1e9a04b6d2",
    tool: "edit_file",
    target: "src/auth.ts",
    held: false,
    afterHash: "b41d07e2a9c35f18",
    currentHash: "b41d07e2a9c35f18",
    undoReceipt: "e90a3b5d7f12",
  },
  {
    receipt: "3d81f0c2a9b4",
    tool: "write_file",
    target: "config/routes.json",
    held: false,
    afterHash: "5e0a91c4d27b8f36",
    currentHash: "c417fb80632ade95",
    undoReceipt: "a6c4d81e2b09",
  },
  {
    receipt: "9f2c4b1a7e05",
    tool: "edit_file",
    target: "scripts/deploy.sh",
    held: true,
    afterHash: "08f3a6b1dc52e97a",
    currentHash: "08f3a6b1dc52e97a",
    undoReceipt: "1b7e50c3a8f4",
  },
];

export interface DemoState {
  /** Calls rolled back, in the order it happened. */
  undone: readonly { receipt: string; forced: boolean }[];
  /** The call whose undo was refused because its file changed since. */
  conflict: string | null;
}

export const START: DemoState = { undone: [], conflict: null };

export type DemoEvent = "undo" | "force" | "reset";

export type Standing = "Committed" | "Conflict" | "Rolled back";

export function standingOf(state: DemoState, action: AgentAction): Standing {
  if (state.undone.some((u) => u.receipt === action.receipt)) return "Rolled back";
  return state.conflict === action.receipt ? "Conflict" : "Committed";
}

/** The newest call that can still be undone. */
export function nextUndo(state: DemoState): AgentAction | null {
  return SESSION.findLast((a) => standingOf(state, a) !== "Rolled back") ?? null;
}

export function demo(state: DemoState, event: DemoEvent): DemoState {
  if (event === "reset") return START;
  const next = nextUndo(state);
  if (!next) return state;
  const undone = (forced: boolean): DemoState => ({
    undone: [...state.undone, { receipt: next.receipt, forced }],
    conflict: null,
  });
  if (event === "force") return state.conflict ? undone(true) : state;
  if (next.currentHash === next.afterHash) return undone(false);
  return state.conflict ? state : { ...state, conflict: next.receipt };
}

/** What the same click is in a terminal. */
export const command = (state: DemoState) =>
  state.conflict ? "tenon undo --force" : "tenon undo";
