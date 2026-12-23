import type { Finding, Severity } from "@/lib/types";

const TONE: Record<Severity, string> = {
  critical: "border-block text-block-text",
  high: "border-block text-block-text",
  medium: "border-tainted text-tainted",
  low: "border-line-strong text-muted",
};

/** One finding: the plain explanation and its exact location in one block. */
export function FindingRow({ finding }: { finding: Finding }) {
  const summary = finding.human_summary_json;
  return (
    <article className="min-w-0 rounded-md border border-line bg-surface">
      <header className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-b border-line px-4 py-3">
        <h3 className="min-w-0 text-sm font-medium">{finding.title}</h3>
        <span className={`rounded border px-1.5 font-mono text-[11px] ${TONE[finding.severity]}`}>
          {finding.severity}
        </span>
        <span className="font-mono text-[11px] text-muted">{finding.owasp_ids.join(" ")}</span>
      </header>
      <dl className="grid divide-y divide-line md:grid-cols-3 md:divide-x md:divide-y-0">
        {(
          [
            ["What happened", summary.what_happened],
            ["What’s at stake", summary.at_stake],
            ["How Tenon stops it", summary.how_tenon_stops],
          ] as const
        ).map(([term, text]) => (
          <div key={term} className="min-w-0 px-4 py-3">
            <dt className="text-xs text-muted">{term}</dt>
            <dd className="mt-1 text-sm break-words">{text}</dd>
          </div>
        ))}
      </dl>
      <div className="border-t border-line bg-sunken px-4 py-2.5 font-mono text-xs">
        <p className="break-all text-muted">
          {finding.rule_id} at {finding.file_path}:{finding.line}
        </p>
        <pre className="mt-1 overflow-x-auto">{finding.snippet}</pre>
      </div>
    </article>
  );
}
