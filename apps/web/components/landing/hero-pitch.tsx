const FACTS = [
  "Apache-2.0",
  "MCP 2026-07-28 & 2025",
  "Deterministic Rust (no LLM)",
  "100% Local Runtime",
];

/** What Tenon is, beside the scanner. */
export function HeroPitch() {
  return (
    <div className="min-w-0">
      <h1 className="font-serif text-[2.75rem] leading-[1.02] tracking-tight text-balance sm:text-6xl xl:text-7xl">
        Security guardrails and deterministic undo for MCP agents.
      </h1>
      <p className="mt-5 max-w-xl text-base text-muted">
        Scan public MCP repos statically. Then one Rust proxy snapshots your agent’s file edits, so
        one command rolls them back. In enforce mode it also stops rug-pulls and secret-file access,
        and holds writes once any server returns untrusted content.
      </p>
      <ul aria-label="At a glance" className="mt-5 flex flex-wrap gap-1.5">
        {FACTS.map((fact) => (
          <li
            key={fact}
            className="rounded border border-line-strong bg-surface px-1.5 py-0.5 font-mono text-[11px] sm:px-2 sm:text-xs"
          >
            {fact}
          </li>
        ))}
      </ul>
    </div>
  );
}
