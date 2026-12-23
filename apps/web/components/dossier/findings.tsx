"use client";

import { useState } from "react";
import type { Finding, Tile } from "@/lib/types";
import { findingKey, FindingCard, SEVERITIES } from "../finding-card";

const PAGE = 20;

export function Findings({
  findings,
  tile,
  onClear,
}: {
  findings: Finding[];
  /** The matrix tile being filtered by. */
  tile: Tile | null;
  onClear: () => void;
}) {
  const [shown, setShown] = useState(PAGE);
  const matching = findings
    .filter((f) => !tile || f.owasp_ids.includes(tile.id))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  return (
    <div className="space-y-3">
      {tile && (
        <p className="flex flex-wrap items-center gap-x-3 text-sm">
          <span>
            {matching.length} of {findings.length} findings map to {tile.id} {tile.name}
          </span>
          <button type="button" onClick={onClear} className="underline">
            Show all findings
          </button>
        </p>
      )}
      {matching.length === 0 && (
        <p className="rounded-md border border-line bg-surface p-4 text-sm">
          {tile?.status === "RUNTIME_ONLY"
            ? "A static scan cannot prove this category. tenon proxy and tenon shield enforce it on live traffic."
            : "The static rules matched nothing here."}
        </p>
      )}
      {matching.slice(0, shown).map((finding) => (
        <FindingCard key={findingKey(finding)} finding={finding} />
      ))}
      {matching.length > shown && (
        <button
          type="button"
          onClick={() => setShown((n) => n + PAGE)}
          className="rounded border border-line-strong bg-surface px-4 py-2 text-sm hover:border-ink"
        >
          Show {Math.min(PAGE, matching.length - shown)} more of {matching.length - shown}
        </button>
      )}
    </div>
  );
}
