"use client";

import { CopyButton } from "../code";
import { START_COMMAND } from "../dashboard/live";
import { TokenForm } from "../dashboard/token-form";
import { useGateway, type Link } from "../dashboard/use-gateway";
import { LocalOnly } from "../local-only";

const TEXT: Record<Exclude<Link, "hosted">, string> = {
  looking: "Looking for a local tenon-proxy",
  live: "Local tenon-proxy connected",
  locked: "tenon-proxy is running on 127.0.0.1:8789, not connected",
  offline: "No local tenon-proxy on 127.0.0.1:8789",
};

export function BridgeStatus() {
  const { link, problem, submitToken } = useGateway();
  if (link === "hosted") {
    return (
      <LocalOnly>
        Install the proxy where your agent runs with the settings below. To watch it and answer held
        calls, run this web app on that same machine.
      </LocalOnly>
    );
  }
  const live = link === "live";
  return (
    <div className="space-y-3">
      <section
        aria-label="Local proxy bridge"
        aria-live="polite"
        className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-line bg-surface px-4 py-3"
      >
        <p className="flex items-center gap-2 text-sm">
          <span aria-hidden="true" className="relative flex size-2">
            {live && (
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-clean opacity-60" />
            )}
            <span
              className={`relative inline-flex size-2 rounded-full ${
                live ? "bg-clean" : link === "locked" ? "bg-tainted" : "border border-muted"
              }`}
            />
          </span>
          {TEXT[link]}
        </p>
        {link === "offline" && (
          <div className="flex max-w-full min-w-0 items-center gap-2">
            <code className="min-w-0 overflow-x-auto rounded-sm bg-sunken px-2 py-1 font-mono text-xs whitespace-nowrap">
              {START_COMMAND}
            </code>
            <CopyButton text={START_COMMAND} label="launch command" />
          </div>
        )}
      </section>
      {link === "locked" && <TokenForm problem={problem} onSubmit={submitToken} />}
    </div>
  );
}
