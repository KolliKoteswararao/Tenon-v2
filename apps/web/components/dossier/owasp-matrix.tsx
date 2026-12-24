import type { Matrix, TileStatus } from "@/lib/types";

const TILE: Record<TileStatus, { box: string; word: string; text: string; led: string }> = {
  PASSING: { box: "border-line bg-surface", word: "No findings", text: "text-clean", led: "bg-clean" },
  WARNING: {
    box: "border-tainted bg-surface",
    word: "Warning",
    text: "text-tainted",
    led: "bg-tainted",
  },
  FAILING: { box: "border-block bg-surface", word: "Failing", text: "text-block-text", led: "bg-block" },
  RUNTIME_ONLY: {
    box: "border-dashed border-line-strong bg-sunken",
    word: "Runtime only",
    text: "text-muted",
    led: "border border-muted",
  },
};

export function OwaspMatrix({
  matrix,
  selected,
  onSelect,
}: {
  matrix: Matrix;
  selected?: string | null;
  /** Without it the tiles are a read-only scorecard. */
  onSelect?: (id: string | null) => void;
}) {
  const counts = [
    ["No findings", matrix.passing, "text-clean"],
    ["Warnings", matrix.warnings, "text-tainted"],
    ["Failing", matrix.failing, "text-block-text"],
    ["Runtime Only", matrix.runtime_only, "text-muted"],
  ] as const;
  return (
    <section aria-labelledby="owasp-title">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <h2 id="owasp-title" className="font-serif text-2xl">
          OWASP MCP and Agentic Top 10
        </h2>
        <p className="flex flex-wrap gap-x-4 text-sm">
          {counts.map(([label, count, tone]) => (
            <span key={label} className={tone}>
              <span className="font-mono">{count}</span> {label}
            </span>
          ))}
        </p>
      </div>
      <ul className="mt-3 grid grid-cols-2 gap-1.5 sm:grid-cols-4 md:grid-cols-5 lg:grid-cols-10">
        {matrix.tiles.map((tile) => {
          const style = TILE[tile.status];
          const active = selected === tile.id;
          const Box = onSelect ? "button" : "div";
          return (
            <li key={tile.id} className="min-w-0">
              <Box
                {...(onSelect && {
                  type: "button" as const,
                  "aria-pressed": active,
                  onClick: () => onSelect(active ? null : tile.id),
                })}
                title={`${tile.id} ${tile.name}`}
                className={`flex h-full w-full min-w-0 flex-col rounded-sm border p-2 text-left ${style.box} ${
                  active ? "outline-2 outline-ink" : onSelect ? "hover:border-ink" : ""
                }`}
              >
                <span className="flex items-center justify-between gap-1">
                  <span className="font-mono text-xs">{tile.id}</span>
                  <span aria-hidden="true" className={`size-1.5 rounded-full ${style.led}`} />
                </span>
                <span className="mt-1 text-[11px] leading-snug break-words">{tile.name}</span>
                <span className={`mt-auto pt-2 text-[11px] leading-snug ${style.text}`}>
                  {tile.note ??
                    (tile.findings ? `${style.word}: ${tile.findings}` : style.word)}
                </span>
              </Box>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
