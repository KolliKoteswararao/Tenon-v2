const FACTS = [
  "Apache-2.0",
  "MCP 2026-07-28 & 2025",
  "Deterministic Rust (no LLM)",
  "Proxy runs on your machine",
];

/** What Tenon is, beside the scanner. */
export function HeroPitch() {
  return (
    <div className="min-w-0">
      <h1 className="font-serif text-[2.75rem] leading-[1.02] tracking-tight text-balance sm:text-6xl xl:text-7xl">
        Deterministic undo and security guardrails for MCP agents.
      </h1>
      <p className="mt-5 max-w-xl text-base text-muted">
        For developers whose AI agents use MCP (Model Context Protocol) tools. Check a server’s
        public code here, free. Then run Tenon on your machine: it copies a file before an MCP tool
        changes it, so one command puts it back.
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
      <a href="#install" className="mt-5 inline-block text-sm underline underline-offset-4">
        Install the local proxy
      </a>
    </div>
  );
}
