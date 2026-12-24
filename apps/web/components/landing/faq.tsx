// A server component with native disclosures: no script, and a hosted build
// sends the browser only the hosted wording.

import { Plus } from "lucide-react";

const THREAT_MODEL = "https://github.com/KolliKoteswararao/Tenon-v2/blob/main/THREAT_MODEL.md";

const Mono = ({ children }: { children: React.ReactNode }) => (
  <code className="font-mono text-[0.85em] break-words text-ink">{children}</code>
);

// Every answer is grounded in README.md and THREAT_MODEL.md.
const questions = (hosted: boolean): { ask: React.ReactNode; answer: React.ReactNode }[] => [
  {
    ask: "What runs on this website vs. on my machine?",
    answer: (
      <>
        Public repo scans, the Directory and README badges run on the hosted worker.{" "}
        <Mono>tenon proxy</Mono>, file snapshots and <Mono>HOLD</Mono> approvals run on your
        machine. The proxy talks to the MCP servers you configured and sends nothing to this
        website, so your source, workspace files and <Mono>.env</Mono> do not reach it that way.
        This site receives only what you give it: the repo you ask it to scan, and any config you
        paste into it.
      </>
    ),
  },
  {
    ask: (
      <>
        How does <Mono>tenon undo</Mono> avoid wiping edits I made myself?
      </>
    ),
    answer: (
      <>
        Each <Mono>L1</Mono> snapshot records the file’s SHA-256 before the write and after it.
        Before rolling back, Tenon hashes the file on disk again. If it is not what the agent left,{" "}
        <Mono>tenon undo</Mono> changes nothing and exits 1, unless you pass <Mono>--force</Mono>.
        Force overrides only this content check, never the path guards.
      </>
    ),
  },
  {
    ask: "How is Tenon different from an LLM guardrail?",
    answer: (
      <>
        A model that judges tool calls adds latency, spends tokens and can be prompt-injected,
        because it reads the attacker’s text. Tenon applies fixed rules in Rust: path boundaries
        and lockfile pins in the proxy, SQL AST checks in <Mono>tenon shield</Mono>. The same input
        gives the same verdict, recorded in signed SQLite receipts. It does not judge intent; that
        question goes to a person.
      </>
    ),
  },
  {
    ask: "What happens if an agent reads a poisoned GitHub issue and tries to edit my files?",
    answer: (
      <>
        Every <Mono>tenon proxy</Mono> in a workspace shares taint over a local hub
        {hosted ? "" : " (127.0.0.1:8789)"}. Reading untrusted content marks the workspace tainted.
        In enforce mode, a write that would have run as <Mono>L1</Mono> then becomes{" "}
        <Mono>L3</Mono> and waits on <Mono>HOLD</Mono> for you, while shell calls and unapproved
        hosts are blocked. A file write you approve is still snapshotted just before it runs, so{" "}
        <Mono>tenon undo</Mono> can revert it. Spotting untrusted content is heuristic.
      </>
    ),
  },
  {
    ask: "Which MCP protocol versions are supported?",
    answer: (
      <>
        The stateless <Mono>2026-07-28</Mono> revision and the earlier ones that start with{" "}
        <Mono>initialize</Mono> (<Mono>2025-06-18</Mono>, <Mono>2025-11-25</Mono>), over stdio and
        HTTP.
      </>
    ),
  },
  {
    ask: "What does Tenon not cover?",
    answer: (
      <>
        Tenon governs MCP traffic, not an agent’s built-in shell or editor. Undo restores only the
        files a call names, and an approved external write cannot be undone. The static scanner is
        lexical: it does not follow a value through other variables or files, so it can miss
        things. That is why a clean badge reads “Static · 0 findings” and does not call the code
        safe. The{" "}
        <a href={THREAT_MODEL} className="text-ink underline">
          threat model
        </a>{" "}
        lists the rest.
      </>
    ),
  },
  {
    ask: "Is Tenon free and open source?",
    answer: (
      <>
        Yes, under Apache-2.0. The CLI scanner, the local proxy with deterministic undo, the{" "}
        <Mono>tenon shield</Mono> gateway and the public repo badges are free to use.
      </>
    ),
  },
];

export function Faq({ hosted }: { hosted: boolean }) {
  return (
    <section id="faq" aria-labelledby="faq-title" className="border-t border-line">
      <div className="mx-auto grid max-w-7xl gap-8 px-4 py-14 sm:px-6 sm:py-20 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
        <h2 id="faq-title" className="font-serif text-4xl leading-tight sm:text-5xl">
          Frequently asked questions
        </h2>
        <div className="min-w-0 divide-y divide-line border-y border-line">
          {questions(hosted).map(({ ask, answer }, index) => (
            <details key={index} className="group">
              <summary className="flex cursor-pointer list-none items-start justify-between gap-4 py-4 [&::-webkit-details-marker]:hidden">
                <h3 className="min-w-0 text-base font-medium">{ask}</h3>
                <Plus
                  aria-hidden="true"
                  size={16}
                  strokeWidth={1.5}
                  className="mt-1 shrink-0 text-muted group-open:rotate-45"
                />
              </summary>
              <p className="max-w-prose pb-5 text-sm leading-relaxed text-muted">{answer}</p>
            </details>
          ))}
        </div>
      </div>
    </section>
  );
}
