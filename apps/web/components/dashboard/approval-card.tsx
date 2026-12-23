"use client";

import { useState } from "react";
import { toast } from "sonner";
import type { HoldEvent } from "@/lib/gateway";
import { Code, CopyButton } from "../code";
import { BRIDGE } from "./use-gateway";

type Choice = "approve_once" | "kill_session";

/** One held call: what is asked, what each answer does, and the whole change. */
export function ApprovalCard({ hold, token }: { hold: HoldEvent; token: string }) {
  const [sending, setSending] = useState<Choice | null>(null);
  const answer = async (action: Choice) => {
    setSending(action);
    try {
      const response = await fetch(`${BRIDGE}/decisions/${encodeURIComponent(hold.request_id)}`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify({ action }),
      });
      if (response.ok) {
        toast.success(action === "approve_once" ? "Approved once" : "Session killed");
        return;
      }
      toast.error(
        response.status === 404
          ? "This call was already answered or has timed out."
          : `The proxy refused the answer (${response.status}).`,
      );
    } catch {
      toast.error("Could not reach the proxy on 127.0.0.1:8789. The call is still held.");
    }
    setSending(null);
  };

  return (
    <article
      aria-label={`Approval needed for ${hold.tool}`}
      className="min-w-0 overflow-hidden rounded-md border-2 border-tainted bg-surface"
    >
      <header className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line px-4 py-3">
        <span className="rounded-sm border border-tainted px-1.5 font-mono text-xs text-tainted">
          HOLD
        </span>
        <h3 className="min-w-0 text-base font-medium break-words">
          <code className="font-mono">{hold.tool}</code> on {hold.server ?? "server"} is waiting for
          you
        </h3>
      </header>
      <div className="px-4 py-3 text-sm leading-relaxed">
        <p>
          This session has read text an outsider could have written, and the agent now wants to make
          a change. Read the change below before answering: it may be what that text asked for.
        </p>
        <p className="mt-2 text-muted">
          <strong className="font-medium text-ink">Approve Once</strong> lets this one call through.{" "}
          <strong className="font-medium text-ink">Kill Session (RST)</strong> refuses it and every
          later call from this session.
        </p>
      </div>
      <div className="border-t border-line">
        <div className="flex flex-wrap items-center justify-between gap-2 bg-sunken px-4 py-2">
          <p className="min-w-0 font-mono text-xs break-all">
            {hold.reason} · session {hold.session_id?.slice(0, 8)} · request{" "}
            {hold.request_id.slice(0, 8)}
          </p>
          <CopyButton text={hold.diff} label="held change" />
        </div>
        <div className="max-h-112 overflow-auto border-t border-line" data-lenis-prevent>
          <Code code={hold.diff} lang="diff" />
        </div>
      </div>
      <div className="flex flex-wrap gap-2 border-t border-line px-4 py-3">
        <button
          type="button"
          disabled={sending !== null}
          onClick={() => answer("approve_once")}
          className="rounded border-2 border-ink bg-ink px-4 py-2 text-sm text-paper active:translate-y-px disabled:opacity-50"
        >
          Approve Once
        </button>
        <button
          type="button"
          disabled={sending !== null}
          onClick={() => answer("kill_session")}
          className="rounded border-2 border-block px-4 py-2 text-sm text-block-text hover:bg-sunken active:translate-y-px disabled:opacity-50"
        >
          Kill Session (RST)
        </button>
      </div>
    </article>
  );
}
