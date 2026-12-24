"use client";

import { useReducer, useRef } from "react";
import {
  command,
  demo,
  nextUndo,
  SESSION,
  standingOf,
  START,
  type AgentAction,
  type DemoEvent,
  type DemoState,
  type Standing,
} from "@/lib/undo-demo";

const STANDING_TONE: Record<Standing, string> = {
  Committed: "text-ink",
  "Rolled back": "text-clean",
  Conflict: "text-block-text",
};

const newestFirst = [...SESSION].reverse();

const story = (action: AgentAction) => {
  if (action.held) return "A GitHub issue was read first, so this write was held. You approved it.";
  return action.currentHash === action.afterHash
    ? "Ran quietly in a clean session."
    : "Ran quietly. You then edited the file by hand.";
};

function Call({ state, action }: { state: DemoState; action: AgentAction }) {
  const standing = standingOf(state, action);
  const undone = state.undone.find((u) => u.receipt === action.receipt);
  return (
    <li className="grid min-w-0 grid-cols-[minmax(0,1fr)_auto] items-start gap-x-3 gap-y-1 px-4 py-3">
      <p className="min-w-0 font-mono text-xs">
        <span
          className={`mr-2 inline-block rounded-sm border px-1.5 whitespace-nowrap ${action.held ? "border-tainted text-tainted" : "border-line-strong"}`}
        >
          {action.held ? "L1 → L3" : "L1"}
        </span>
        <span className="break-words">
          {action.tool} {action.target}
        </span>
      </p>
      <span className={`font-mono text-xs whitespace-nowrap ${STANDING_TONE[standing]}`}>
        {standing}
      </span>
      <p className="col-span-2 text-sm">{story(action)}</p>
      <p className="col-span-2 font-mono text-xs break-words text-muted">
        <span className="whitespace-nowrap">receipt {action.receipt}</span>
        {undone && (
          <>
            {" · "}
            <span className="whitespace-nowrap">undo receipt {action.undoReceipt}</span>
            {undone.forced && " · forced, your edit was overwritten"}
          </>
        )}
      </p>
      {undone && !undone.forced && (
        <p className="col-span-2 font-mono text-xs break-words text-clean">
          SHA-256 matched {action.afterHash}
        </p>
      )}
    </li>
  );
}

/** The preview at one moment. `send` moves it on. */
export function UndoDemoView({
  state,
  send,
}: {
  state: DemoState;
  send: (event: DemoEvent) => void;
}) {
  const undo = useRef<HTMLButtonElement>(null);
  const next = nextUndo(state);
  const refused = SESSION.find((a) => a.receipt === state.conflict);
  const last = state.undone.at(-1);
  const rolled = SESSION.find((a) => a.receipt === last?.receipt);
  const status = refused
    ? ""
    : !next
      ? "Nothing left to undo. All three calls are rolled back."
      : rolled
        ? `Rolled back ${rolled.tool} on ${rolled.target}.`
        : "Three writes committed. Undo takes the newest first.";

  return (
    <section
      aria-labelledby="preview-title"
      className="min-w-0 rounded-md border border-line-strong bg-surface"
    >
      <header className="border-b border-line px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id="preview-title" className="text-sm font-medium">
            Undo one agent session
          </h3>
          <span className="rounded-sm border border-line-strong px-1.5 font-mono text-xs">
            Interactive preview
          </span>
        </div>
        <p className="mt-1 text-xs text-muted">
          A simulation of the local proxy in enforce mode, running in this page. No file is touched
          and nothing is sent.
        </p>
      </header>

      <ol aria-label="Agent calls, newest first" className="divide-y divide-line">
        {newestFirst.map((action) => (
          <Call key={action.receipt} state={state} action={action} />
        ))}
      </ol>

      {refused && (
        <div role="alert" className="mx-4 mb-3 rounded-md border border-block p-3">
          <p className="text-sm font-medium text-block-text">
            Conflict detected (SHA-256 mismatch)
          </p>
          <p className="mt-1 text-sm break-words">
            <code className="font-mono text-xs">{refused.target}</code> changed since the agent
            wrote it, so nothing was touched.
          </p>
          <dl className="mt-2 grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 font-mono text-xs break-all">
            <dt className="text-muted">expected</dt>
            <dd>{refused.afterHash}</dd>
            <dt className="text-muted">found</dt>
            <dd>{refused.currentHash}</dd>
          </dl>
          <button
            type="button"
            onClick={() => {
              send("force");
              // This button is about to go; keep a keyboard user in place.
              undo.current?.focus();
            }}
            className="mt-3 rounded border-2 border-block px-3 py-1 text-sm text-block-text hover:bg-sunken"
          >
            Force undo
          </button>
        </div>
      )}

      <footer className="border-t border-line px-4 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            ref={undo}
            type="button"
            onClick={() => send("undo")}
            aria-disabled={!next || Boolean(refused)}
            className="rounded bg-ink px-4 py-2 text-sm text-paper aria-disabled:cursor-default aria-disabled:opacity-40"
          >
            Undo last
          </button>
          <button
            type="button"
            onClick={() => send("reset")}
            className="rounded border border-line-strong px-4 py-2 text-sm hover:border-ink"
          >
            Reset demo
          </button>
          <code className="ml-auto font-mono text-xs text-muted">$ {command(state)}</code>
        </div>
        <p role="status" className="mt-2 min-h-5 text-sm break-words">
          {status}
        </p>
      </footer>
    </section>
  );
}

export function UndoDemo() {
  const [state, send] = useReducer(demo, START);
  return <UndoDemoView state={state} send={send} />;
}
