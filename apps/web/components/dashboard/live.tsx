"use client";

import { explain, type FeedItem, type Outcome } from "@/lib/gateway";
import { CopyButton } from "../code";
import { LocalOnly } from "../local-only";
import { ApprovalCard } from "./approval-card";
import { TokenForm } from "./token-form";
import type { Bridge } from "./use-gateway";

export const START_COMMAND =
  "tenon proxy --listen 127.0.0.1:8791 -- npx -y @modelcontextprotocol/server-filesystem .";

const TONE: Record<Outcome | "TAINTED" | "DRIFT", string> = {
  ALLOW: "border-clean text-clean",
  BLOCK: "border-block text-block-text",
  HOLD: "border-tainted text-tainted",
  RST: "border-block text-block-text",
  TAINTED: "border-tainted text-tainted",
  DRIFT: "border-block text-block-text",
};

const clock = (ms?: number) => (ms ? new Date(ms).toLocaleTimeString() : "");

function Row({ item }: { item: FeedItem }) {
  const badge =
    item.type === "decision" ? item.decision : item.type === "taint" ? "TAINTED" : "DRIFT";
  const facts =
    item.type === "decision"
      ? [item.mode, item.lane, item.reason, item.receipt_hash && `receipt ${item.receipt_hash.slice(0, 16)}`]
      : item.type === "drift"
        ? [item.reason]
        : ["CLEAN -> TAINTED"];
  return (
    <li className="grid min-w-0 gap-x-4 gap-y-1 px-4 py-3 sm:grid-cols-[6rem_minmax(0,1fr)_auto]">
      <span
        className={`w-fit self-start rounded-sm border px-1.5 font-mono text-xs ${TONE[badge]}`}
      >
        {badge}
      </span>
      <div className="min-w-0">
        <p className="text-sm break-words">{explain(item)}</p>
        <p className="mt-0.5 font-mono text-xs break-all text-muted">
          {[item.server, item.session_id?.slice(0, 8), ...facts].filter(Boolean).join(" · ")}
        </p>
      </div>
      <time className="font-mono text-xs text-muted">{clock(item.timestamp_ms)}</time>
    </li>
  );
}

export function Live({
  link,
  state,
  token,
  problem,
  submitToken,
  onTryUndo,
}: Bridge & { onTryUndo: () => void }) {
  if (link === "hosted") {
    return (
      <div className="space-y-3">
        <LocalOnly>
          This hosted site cannot see your agent or approve its calls. Run the web app on the machine
          where the proxy runs (<code className="font-mono">npm run dev</code> in{" "}
          <code className="font-mono">apps/web</code>) and open{" "}
          <code className="font-mono">http://127.0.0.1:4311/dashboard</code>.
        </LocalOnly>
        <button
          type="button"
          onClick={onTryUndo}
          className="rounded bg-ink px-4 py-2 text-sm text-paper"
        >
          Try the undo preview
        </button>
      </div>
    );
  }
  return (
    <div className="space-y-6">
      {link === "offline" && (
        <div className="rounded-md border border-line bg-surface p-4">
          <p className="text-sm">
            No <code className="font-mono">tenon proxy</code> on 127.0.0.1:8789. Start one and this
            page connects by itself:
          </p>
          <div className="mt-2 flex min-w-0 items-center gap-2">
            <code className="min-w-0 overflow-x-auto rounded-sm bg-sunken px-2 py-1 font-mono text-xs whitespace-nowrap">
              {START_COMMAND}
            </code>
            <CopyButton text={START_COMMAND} label="start command" />
          </div>
          <p className="mt-2 text-xs text-muted">
            Calls are only held in enforce mode, which needs a lockfile: run{" "}
            <code className="font-mono">tenon lock</code>, then add{" "}
            <code className="font-mono">--mode enforce</code>.
          </p>
        </div>
      )}

      {link === "locked" && <TokenForm problem={problem} onSubmit={submitToken} />}

      <section aria-labelledby="holds-title" aria-live="assertive">
        <h2 id="holds-title" className="font-serif text-2xl">
          Held calls <span className="font-mono text-base text-muted">{state.holds.length}</span>
        </h2>
        {state.holds.length === 0 ? (
          <p className="mt-2 text-sm text-muted">Nothing is waiting for you.</p>
        ) : (
          <div className="mt-3 space-y-3">
            {state.holds.map((hold) => (
              token && <ApprovalCard key={hold.request_id} hold={hold} token={token} />
            ))}
          </div>
        )}
      </section>

      <div className="grid min-w-0 gap-6 lg:grid-cols-[minmax(0,1fr)_16rem]">
        <section aria-labelledby="feed-title" className="min-w-0">
          <h2 id="feed-title" className="font-serif text-2xl">
            Wire events
          </h2>
          {state.feed.length === 0 ? (
            <p className="mt-2 text-sm text-muted">
              {link === "live"
                ? "Connected. Events appear as your agent calls tools."
                : "Events appear here while a proxy is running."}
            </p>
          ) : (
            <ul className="mt-3 divide-y divide-line rounded-md border border-line bg-surface">
              {state.feed.map((item) => (
                <Row key={item.key} item={item} />
              ))}
            </ul>
          )}
        </section>
        <section aria-labelledby="sessions-title" className="min-w-0">
          <h2 id="sessions-title" className="font-serif text-2xl">
            Sessions
          </h2>
          {state.sessions.length === 0 ? (
            <p className="mt-2 text-sm text-muted">None seen yet.</p>
          ) : (
            <ul className="mt-3 space-y-2">
              {state.sessions.map((session) => (
                <li key={session.id} className="rounded-md border border-line bg-surface px-3 py-2">
                  <p className="text-sm break-words">{session.server}</p>
                  <p className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs">
                    <span
                      className={`rounded-sm border px-1.5 ${
                        session.taint === "CLEAN"
                          ? "border-clean text-clean"
                          : "border-tainted text-tainted"
                      }`}
                    >
                      {session.taint}
                    </span>
                    {session.reset && (
                      <span className="rounded-sm border border-block px-1.5 text-block-text">
                        RST
                      </span>
                    )}
                    <span className="text-muted">
                      {session.id.slice(0, 8)} · {session.calls} calls
                    </span>
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
