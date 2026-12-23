import { FIXTURE_OWNER } from "@/lib/config";
import { badgeMarkdown } from "@/lib/generators";
import type { ScanPayload } from "@/lib/types";
import { CopyButton } from "../code";

const gradeTone = (grade: string) =>
  grade.startsWith("A")
    ? "border-clean text-clean"
    : grade === "B" || grade === "C"
      ? "border-tainted text-tainted"
      : "border-block text-block-text";

function Gauge({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 bg-surface px-4 py-3">
      <p className="text-xs text-muted">{label}</p>
      <div className="mt-1 font-mono text-lg break-words">{children}</div>
    </div>
  );
}

export function InstrumentStrip({ scan, origin }: { scan: ScanPayload; origin: string }) {
  const markdown = badgeMarkdown(origin, scan.owner, scan.repo);
  const local = /\/\/(127\.0\.0\.1|localhost|\[::1\])/.test(origin);
  return (
    <div>
      <div className="grid gap-px overflow-hidden rounded-md border border-line bg-line sm:grid-cols-[9rem_1fr]">
        <div className="grid place-items-center bg-surface p-4">
          <div
            aria-label={`Grade ${scan.grade}`}
            role="img"
            className={`grid size-24 place-items-center rounded-sm border-2 outline-1 outline-offset-3 outline-current ${gradeTone(scan.grade)}`}
          >
            <span className="font-serif text-6xl leading-none">{scan.grade}</span>
          </div>
        </div>
        <div className="grid min-w-0 grid-cols-2 gap-px bg-line lg:grid-cols-4">
          <Gauge label="Score">
            {scan.score}
            <span className="text-muted">/100</span>
          </Gauge>
          <Gauge label="Files scanned">
            {scan.files_scanned}
            <span className="text-muted"> / {scan.total_repo_files}</span>
          </Gauge>
          <Gauge label="Scan time">
            {scan.duration_ms}
            <span className="text-muted"> ms</span>
          </Gauge>
          <Gauge label="Lock hash">
            {scan.lock_hash ? (
              <span className="flex items-center gap-2">
                <span title={scan.lock_hash}>{scan.lock_hash.replace(/^sha256:/, "").slice(0, 12)}</span>
                <CopyButton text={scan.lock_hash} label="lock hash" />
              </span>
            ) : (
              <span className="text-sm text-muted">
                {scan.lock ? "Pending: run tenon lock" : "No MCP tools found"}
              </span>
            )}
          </Gauge>
          <div className="col-span-2 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 bg-surface px-4 py-3 lg:col-span-4">
            <p className="text-sm">README badge</p>
            {/* The badge is an SVG route of this app, shown as readers will see it. */}
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={`/api/badge/${encodeURIComponent(scan.owner)}/${encodeURIComponent(scan.repo)}`}
              alt={`Tenon badge: grade ${scan.grade}`}
              height={22}
              className="h-[22px]"
            />
            <CopyButton text={markdown} label="README badge" />
            {local && scan.owner !== FIXTURE_OWNER && (
              <p className="min-w-0 text-xs text-muted">
                This address works on your machine only. Deploy the web app for GitHub to show it.
              </p>
            )}
          </div>
        </div>
      </div>
      {scan.partial && (
        <p className="mt-3 inline-block rounded-sm border border-tainted px-2 py-1 text-xs text-tainted">
          Partial scan — run <code className="font-mono">tenon scan .</code> locally for 100% coverage
        </p>
      )}
    </div>
  );
}
