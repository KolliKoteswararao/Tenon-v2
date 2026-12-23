"use client";

import type { ScenarioCopy } from "@/lib/scenarios";
import type { Step } from "@/lib/types";
import { Code } from "../code";

function Row({ name, value, tone }: { name: string; value: string; tone?: string }) {
  return (
    <div className="grid grid-cols-[minmax(0,11rem)_minmax(0,1fr)] gap-3 border-b border-line py-1.5 last:border-0 max-sm:grid-cols-1 max-sm:gap-0.5">
      <dt className="text-muted break-all">{name}</dt>
      <dd className="break-all" style={{ color: tone }}>
        {value}
      </dd>
    </div>
  );
}

/** The story of the attack, directly above the proof of the current step. */
export function Inspector({ copy, step }: { copy: ScenarioCopy; step: Step | null }) {
  const wire = step?.wire;
  const body = wire?.frame ?? wire?.payload;
  const headers = Object.entries(wire?.headers ?? {});
  return (
    <div className="min-w-0 rounded-md border border-line-strong bg-surface">
      <dl className="grid divide-y divide-line md:grid-cols-3 md:divide-x md:divide-y-0">
        {(
          [
            ["What happened", copy.happened],
            ["What’s at stake", copy.stake],
            ["How Tenon stops it", copy.stops],
          ] as const
        ).map(([term, text]) => (
          <div key={term} className="min-w-0 p-4">
            <dt className="text-xs text-muted">{term}</dt>
            <dd className="mt-1.5 text-sm leading-relaxed">{text}</dd>
          </div>
        ))}
      </dl>

      {step && wire && (
        <>
          <div aria-live="polite" className="border-t border-line px-4 py-3">
            <h3 className="text-sm font-medium">{step.title}</h3>
            <p className="mt-1 max-w-3xl text-sm text-muted">{step.narration}</p>
          </div>
          <div className="grid border-t border-line lg:grid-cols-2 lg:divide-x lg:divide-line">
            <dl className="min-w-0 px-4 py-2.5 font-mono text-xs">
              <Row name="frame" value={wire.phase} />
              <Row name="seq" value={wire.seq === null ? "none" : String(wire.seq)} />
              <Row
                name="taint_state"
                value={wire.taint_state}
                tone={wire.taint_state === "TAINTED" ? "var(--tainted)" : "var(--clean)"}
              />
              <Row
                name="decision"
                value={wire.decision ?? "none"}
                tone={
                  wire.decision === "BLOCK" || wire.decision === "RST"
                    ? "var(--block-text)"
                    : undefined
                }
              />
              <Row
                name="ed25519 receipt"
                value={
                  wire.receipt
                    ? `#${wire.receipt.seq} ${wire.receipt.hash}`
                    : "none, no decision recorded at this step"
                }
              />
              {wire.detail && <Row name="reason" value={wire.detail} />}
              {headers.map(([name, value]) => (
                <Row key={name} name={name} value={value} />
              ))}
            </dl>
            <div
              className="max-h-80 min-w-0 overflow-auto border-line max-lg:border-t"
              data-lenis-prevent
            >
              {body ? (
                <Code code={JSON.stringify(body, null, 2)} lang="json" />
              ) : (
                <p className="p-4 text-xs text-muted">This step carries headers only.</p>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
