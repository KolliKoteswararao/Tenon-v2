import { Snippet } from "../code";
import { UndoDemo } from "./undo-demo";

const QUICKSTART = `tenon scan .         # grade this folder
tenon lock           # pin every tool
tenon undo --last 1  # take one back`;

const Mono = ({ children }: { children: React.ReactNode }) => (
  <code className="font-mono text-[0.85em] break-words text-ink">{children}</code>
);

// Each line states what the Rust crates do today.
const STEPS: { title: string; body: React.ReactNode }[] = [
  {
    title: "Pin & Guard",
    body: (
      <>
        Checks every tool against <Mono>mcp-lock.json</Mono>, keeps paths inside their bounds, and
        refuses secret locations such as <Mono>.ssh</Mono> and <Mono>.env</Mono>, and writes to
        control files such as <Mono>tenon.toml</Mono>.
      </>
    ),
  },
  {
    title: "Classify",
    body: (
      <>
        Reads (<Mono>L0</Mono>) and local file writes (<Mono>L1</Mono>) run quietly. External
        writes with a declared inverse are <Mono>L2</Mono>. Anything irreversible or unrecognised
        (<Mono>L3</Mono>), and any write in a tainted session, waits on <Mono>HOLD</Mono>.
      </>
    ),
  },
  {
    title: "Snapshot & Cap",
    body: (
      <>
        Before an <Mono>L1</Mono> write, the file is copied to <Mono>.tenon/blobs</Mono> and logged
        in a local SQLite (WAL) journal. A session is capped at 50 files, 10 deletes and 200 writes
        by default.
      </>
    ),
  },
  {
    title: "Conflict-Safe Undo",
    body: (
      <>
        <Mono>tenon undo</Mono> rolls back newest first. It compares SHA-256 hashes and will not
        overwrite a file you changed since, unless you pass <Mono>--force</Mono>. Each undo appends
        its own Ed25519-signed receipt.
      </>
    ),
  },
];

export function HowItWorks() {
  return (
    <section id="how-it-works" className="border-b border-line">
      <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 sm:py-20">
        <h2 className="max-w-3xl font-serif text-4xl leading-tight sm:text-5xl">How it works</h2>
        <p className="mt-3 max-w-2xl text-muted">
          This website reads public code. Everything that touches your files runs on your machine.
        </p>

        <div className="mt-8 grid overflow-hidden rounded-md border border-line-strong md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
          <div className="min-w-0 border-line-strong p-4 max-md:border-b md:border-r">
            <h3 className="font-mono text-xs">Hosted static scan · this website</h3>
            <p className="mt-2 text-sm text-muted">
              Paste a public repo above. A worker reads its code and returns a grade and findings.
              It never runs the server.
            </p>
          </div>
          <div className="min-w-0 bg-surface p-4">
            <h3 className="font-mono text-xs">Local runtime proxy · your machine</h3>
            <p className="mt-2 text-sm text-muted">
              <Mono>tenon wrap</Mono> puts <Mono>tenon proxy</Mono> between your agent and each MCP
              server in your config. The four steps below happen there.
            </p>
          </div>
        </div>

        <ol
          aria-label="Runtime pipeline"
          className="mt-3 grid gap-px overflow-hidden rounded-md border border-line bg-line sm:grid-cols-2 xl:grid-cols-4"
        >
          {STEPS.map((step, index) => (
            <li key={step.title} className="min-w-0 bg-surface p-4">
              <p aria-hidden="true" className="font-mono text-xs text-muted">
                0{index + 1}
              </p>
              <h3 className="mt-2 font-serif text-2xl">{step.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-muted">{step.body}</p>
            </li>
          ))}
        </ol>

        <p className="mt-3 rounded-md border border-tainted px-4 py-3 text-sm">
          The default is <Mono>audit</Mono> mode: Tenon snapshots and records, and blocks or holds
          nothing. To turn the gates on, run <Mono>tenon wrap --mode enforce</Mono>, then{" "}
          <Mono>tenon lock</Mono>.
        </p>

        <div className="mt-8 grid items-start gap-4 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
          <UndoDemo />
          <div className="min-w-0 space-y-3">
            <Snippet title="Quickstart" code={QUICKSTART} lang="bash" />
            <p className="text-sm text-muted">
              Undo covers calls that went through the proxy, so run <Mono>tenon wrap</Mono> once
              first. To install from a clone:
            </p>
            <p className="text-sm">
              <Mono>cargo install --locked --path crates/tenon-cli</Mono>
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
