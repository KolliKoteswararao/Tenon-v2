import { UndoDemo } from "./undo-demo";

const Mono = ({ children }: { children: React.ReactNode }) => (
  <code className="font-mono text-[0.85em] break-words text-ink">{children}</code>
);

// Each line states what the Rust crates do today.
const PATH: { id: string; label: React.ReactNode; width: string }[] = [
  { id: "call", label: "agent call", width: "md:flex-1" },
  {
    id: "copy",
    label: (
      <>
        proxy saves a pre-write copy in <Mono>.tenon/blobs</Mono> (logged in SQLite)
      </>
    ),
    width: "md:flex-[2]",
  },
  { id: "write", label: "MCP server writes the file", width: "md:flex-1" },
];

const STORY: [string, React.ReactNode][] = [
  [
    "What happened",
    "Your agent made three file changes. One came after it read a GitHub issue, and you later fixed another by hand.",
  ],
  [
    "What’s at stake",
    "Putting files back yourself means working out which changes were the agent’s. Rolling everything back blindly takes your own fix with it.",
  ],
  [
    "How Tenon undoes it",
    <>
      <Mono>tenon undo</Mono> restores the saved copies, newest first. A file whose SHA-256 no longer
      matches what the agent left is refused unless you pass <Mono>--force</Mono>.
    </>,
  ],
];

/** Where the copy comes from. Still on purpose: the animated wire below is another path. */
function FlowStrip() {
  return (
    <div className="mt-8 rounded-md border border-line bg-paper p-4 sm:p-6">
      <ol aria-label="A write through the proxy" className="flex flex-col gap-2 md:flex-row">
        {PATH.map((step, index) => (
          <li
            key={step.id}
            className={`flex min-w-0 flex-col items-center gap-2 md:flex-row ${step.width}`}
          >
            {index > 0 && (
              <span aria-hidden="true" className="font-mono text-muted">
                <span className="md:hidden">↓</span>
                <span className="max-md:hidden">→</span>
              </span>
            )}
            <span className="flex w-full min-w-0 items-center self-stretch rounded-md border border-line-strong bg-surface px-3 py-3 text-sm">
              <span className="min-w-0">{step.label}</span>
            </span>
          </li>
        ))}
      </ol>
      <p className="mt-2 rounded-md border border-dashed border-clean px-3 py-2 text-sm">
        <span aria-hidden="true" className="mr-2 font-mono text-clean">
          ↩
        </span>
        <Mono>tenon undo</Mono> puts that copy back, on your machine
      </p>
    </div>
  );
}

export function UndoSection() {
  return (
    <section id="undo" className="border-b border-line">
      <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 sm:py-20">
        <h2 className="max-w-3xl font-serif text-4xl leading-tight sm:text-5xl">
          Conflict-safe Undo for agents
        </h2>
        <p className="mt-3 max-w-2xl text-muted">
          Stopping a bad call is one half. The other is taking back the file changes that did run,
          without overwriting work you did since. It all happens on your machine. Edits made by your
          agent’s built-in editor or shell are not covered.
        </p>

        <FlowStrip />

        <dl className="my-3 grid divide-y divide-line rounded-md border border-line-strong bg-surface md:grid-cols-3 md:divide-x md:divide-y-0">
          {STORY.map(([term, text]) => (
            <div key={term} className="min-w-0 p-4">
              <dt className="text-xs text-muted">{term}</dt>
              <dd className="mt-1.5 text-sm leading-relaxed">{text}</dd>
            </div>
          ))}
        </dl>

        <UndoDemo />
      </div>
    </section>
  );
}
