"use client";

import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import {
  canUndo,
  describe,
  laneName,
  standing,
  verdict,
  type Entry,
  type Item,
  type Standing,
} from "@/lib/history";
import { UndoDemo } from "../landing/undo-demo";
import { LocalOnly } from "../local-only";
import type { Bridge } from "./use-gateway";

const LANE_TONE: Record<Entry["lane"], string> = {
  L0: "border-line text-muted",
  L1: "border-line-strong text-ink",
  L2: "border-ink text-ink",
  L3: "border-tainted text-tainted",
};

const STANDING_TONE: Record<Standing, string> = {
  Reversible: "text-ink",
  "Rolled Back": "text-clean",
  Conflict: "text-block-text",
  Failed: "text-block-text",
  Blocked: "text-block-text",
  Pending: "text-tainted",
  Held: "text-tainted",
  "Nothing to undo": "text-muted",
  "Not reversible": "text-muted",
};

const post = (path: string, token: string, body: unknown, signal?: AbortSignal) =>
  fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
    signal,
  });

function Row({ entry, token, changed }: { entry: Entry; token: string; changed: () => void }) {
  const [sending, setSending] = useState(false);
  const [conflict, setConflict] = useState<Item[] | null>(null);
  const state = standing(entry);
  const undo = async (force: boolean) => {
    setSending(true);
    try {
      const response = await post("/api/bridge/undo", token, { receipt: entry.receipt_id, force });
      const answer = verdict(response.status, await response.json().catch(() => null));
      setConflict(answer.kind === "conflict" ? answer.items : null);
      if (answer.kind === "done") toast.success("Undone");
      if (answer.kind === "failed") toast.error(answer.message);
    } catch {
      toast.error("Could not reach this web app. Check the history before trying again.");
    }
    setSending(false);
    changed();
  };

  return (
    <li className="grid min-w-0 gap-x-4 gap-y-2 px-4 py-3 sm:grid-cols-[3rem_minmax(0,1fr)_auto]">
      <span
        title={laneName(entry)}
        className={`w-fit self-start rounded-sm border px-1.5 font-mono text-xs ${LANE_TONE[entry.lane]}`}
      >
        {entry.lane}
      </span>
      <div className="min-w-0">
        <p className="text-sm break-words">{describe(entry)}</p>
        <p className="mt-0.5 font-mono text-xs break-words text-muted">
          {entry.server} · {laneName(entry).toLowerCase()} · session{" "}
          {entry.session_id.slice(0, 8)} · receipt {entry.receipt_id.slice(0, 16)} ·{" "}
          <time className="whitespace-nowrap">
            {new Date(entry.timestamp_ms).toLocaleTimeString()}
          </time>
        </p>
      </div>
      <div className="flex items-center gap-3 self-start sm:justify-end">
        <span className={`font-mono text-xs ${STANDING_TONE[state]}`}>{state}</span>
        {canUndo(entry) && !conflict && (
          <button
            type="button"
            disabled={sending}
            onClick={() => undo(false)}
            aria-label={`Undo ${entry.tool} on ${entry.target ?? entry.server}`}
            className="rounded border border-ink px-3 py-1 text-sm hover:bg-sunken active:translate-y-px disabled:opacity-50"
          >
            Undo
          </button>
        )}
      </div>
      {conflict && (
        <div role="alert" className="min-w-0 rounded-md border border-block p-3 sm:col-span-3">
          <p className="text-sm">
            This is no longer what the call left behind. Undoing it discards whatever changed since.
          </p>
          <ul className="mt-2 space-y-2 font-mono text-xs break-all">
            {conflict.map((item, index) => (
              <li key={index}>
                {item.target ?? entry.tool}
                <br />
                <span className="text-muted">
                  expected {item.expected_hash?.slice(0, 16)}, found{" "}
                  {item.current_hash?.slice(0, 16)}
                </span>
              </li>
            ))}
          </ul>
          <div className="mt-3 flex flex-wrap gap-2">
            <button
              type="button"
              disabled={sending}
              onClick={() => undo(true)}
              className="rounded border-2 border-block px-3 py-1 text-sm text-block-text hover:bg-sunken disabled:opacity-50"
            >
              Overwrite and undo
            </button>
            <button
              type="button"
              disabled={sending}
              onClick={() => setConflict(null)}
              className="rounded border border-line-strong px-3 py-1 text-sm disabled:opacity-50"
            >
              Keep what is there
            </button>
          </div>
        </div>
      )}
    </li>
  );
}

/** The signed record of what calls changed, with one way back per call. */
export function History({ link, token, state }: Bridge) {
  const [entries, setEntries] = useState<Entry[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  // Bumped after an undo made here, in case no event announces it.
  const [undone, setUndone] = useState(0);
  const changed = useCallback(() => setUndone((n) => n + 1), []);

  useEffect(() => {
    if (!token) return;
    const abort = new AbortController();
    const load = async () => {
      try {
        const response = await post("/api/bridge/history", token, {}, abort.signal);
        const body = (await response.json()) as { entries?: Entry[]; error?: string };
        if (abort.signal.aborted) return;
        setProblem(body.entries ? null : (body.error ?? `The proxy answered ${response.status}.`));
        setEntries(body.entries ?? null);
      } catch {
        if (!abort.signal.aborted) setProblem("Could not read the history from the proxy.");
      }
    };
    void load();
    return () => abort.abort();
  }, [token, state.ledger, state.next, undone]);

  const heading = (
    <h2 id="history-title" className="font-serif text-2xl">
      Undo &amp; History
    </h2>
  );
  if (link === "hosted") {
    return (
      <section aria-labelledby="history-title" className="min-w-0 space-y-3">
        {heading}
        <LocalOnly>
          This hosted site cannot see or undo what your agent changed. Run the web app on the machine
          where the proxy runs and open{" "}
          <code className="font-mono">http://127.0.0.1:4311/dashboard</code>.
        </LocalOnly>
        <UndoDemo />
      </section>
    );
  }
  return (
    <section aria-labelledby="history-title" className="min-w-0">
      {heading}
      <p className="mt-2 max-w-prose text-sm text-muted">
        Newest first. Undo restores a file from the snapshot taken before the call, or makes the
        inverse call declared for it.
      </p>
      {!token ? (
        <p className="mt-3 text-sm text-muted">
          History appears once this page is connected to a running proxy. See Live Gateway.
        </p>
      ) : problem ? (
        <p role="alert" className="mt-3 text-sm break-words text-block-text">
          {problem}
        </p>
      ) : entries === null ? (
        <p className="mt-3 text-sm text-muted">Reading the history.</p>
      ) : entries.length === 0 ? (
        <p className="mt-3 text-sm text-muted">
          Nothing recorded yet. Calls appear here as your agent makes them.
        </p>
      ) : (
        <ul className="mt-3 divide-y divide-line rounded-md border border-line bg-surface">
          {entries.map((entry) => (
            <Row key={entry.receipt_id} entry={entry} token={token} changed={changed} />
          ))}
        </ul>
      )}
    </section>
  );
}
