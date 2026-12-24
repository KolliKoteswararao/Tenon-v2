import type { Finding, Severity } from "@/lib/types";
import { langOf } from "@/lib/shiki";
import { Code, CopyButton } from "./code";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_TONE: Record<Severity, string> = {
  critical: "border-block text-block-text",
  high: "border-block text-block-text",
  medium: "border-tainted text-tainted",
  low: "border-line-strong text-muted",
  info: "border-line text-muted",
};

export const findingKey = (f: Finding) => `${f.rule_id}:${f.file_path}:${f.line}:${f.column}`;

const STEPS = ["Way in", "What the attacker does", "Result"];

/** One finding: the explanation, the attack and the proof in one block. */
export function FindingCard({ finding }: { finding: Finding }) {
  const summary = finding.human_summary_json;
  const location = `${finding.file_path}:${finding.line}`;
  const redacted = finding.snippet.includes("[REDACTED]");
  return (
    <article className="min-w-0 overflow-hidden rounded-md border border-line bg-surface">
      <header className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-4 py-3">
        <h3 className="min-w-0 text-base font-medium break-words">{finding.title}</h3>
        <span
          className={`rounded-sm border px-1.5 py-0.5 text-xs ${SEVERITY_TONE[finding.severity]}`}
        >
          {finding.severity}
        </span>
        <span className="flex flex-wrap gap-1">
          {finding.owasp_ids.map((id) => (
            <span key={id} className="rounded-sm border border-line px-1.5 font-mono text-[11px]">
              {id}
            </span>
          ))}
        </span>
      </header>

      <dl className="grid divide-y divide-line border-t border-line md:grid-cols-3 md:divide-x md:divide-y-0">
        {(
          [
            ["What happened", summary.what_happened],
            ["What’s at stake", summary.at_stake],
            ["With Tenon in enforce mode", summary.how_tenon_stops],
          ] as const
        ).map(([term, text]) => (
          <div key={term} className="min-w-0 px-4 py-3">
            <dt className="text-xs text-muted">{term}</dt>
            <dd className="mt-1 text-sm leading-relaxed break-words">{text}</dd>
          </div>
        ))}
      </dl>

      <ol
        aria-label="Attack chain"
        className="grid grid-cols-1 gap-2 border-t border-line px-4 py-3 xl:grid-cols-3"
      >
        {finding.exploit_chain_json.map((step, index) => (
          <li
            key={step}
            className={`min-w-0 rounded-sm border px-3 py-2 ${
              index === finding.exploit_chain_json.length - 1 ? "border-block" : "border-line"
            }`}
          >
            <p className="text-xs text-muted">
              <span className="font-mono">{index + 1}</span> {STEPS[index] ?? "Then"}
            </p>
            <p className="mt-0.5 text-sm break-words">{step}</p>
          </li>
        ))}
      </ol>

      <div className="border-t border-line bg-sunken">
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
          <p className="min-w-0 font-mono text-xs break-all">
            {location} <span className="text-muted">{finding.rule_id}</span>
          </p>
          <CopyButton text={location} label="location" />
        </div>
        <div className="border-t border-line bg-surface">
          <Code code={finding.snippet} lang={langOf(finding.file_path)} />
        </div>
        {finding.unified_diff ? (
          <div className="border-t border-line">
            <div className="flex items-center justify-between gap-2 px-4 py-2">
              <p className="text-xs text-muted">Patch</p>
              <CopyButton text={finding.unified_diff} label="patch" />
            </div>
            <div className="border-t border-line bg-surface">
              <Code code={finding.unified_diff} lang="diff" />
            </div>
          </div>
        ) : (
          <p className="border-t border-line px-4 py-2 text-xs text-muted">
            {redacted
              ? "No patch: this line holds a credential, shown redacted. Remove it from the file and rotate it."
              : "No mechanical patch for this rule. The fix needs a decision in your code."}
          </p>
        )}
      </div>
    </article>
  );
}
