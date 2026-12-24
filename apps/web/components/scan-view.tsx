"use client";

import { AnimatePresence, motion } from "motion/react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { lookupScan, streamScan, WorkerError, type ScanProgress } from "@/lib/api";
import { FIXTURE_OWNER, HOSTED } from "@/lib/config";
import { accessHint, publicOnly } from "@/lib/connect-copy";
import { parseGitHubRepo } from "@/lib/parse-github-repo";
import type { ScanPayload } from "@/lib/types";
import { Findings } from "./dossier/findings";
import { InstrumentStrip } from "./dossier/instrument-strip";
import { LockPolicy } from "./dossier/lock-policy";
import { OwaspMatrix } from "./dossier/owasp-matrix";
import { Trifecta } from "./dossier/trifecta";
import { Tabs } from "./tabs";
import { useWorkerHealth } from "./use-worker-health";

interface Failure {
  code: string;
  message: string;
  /** Set when the worker said what went wrong, which is what a hint needs. */
  error: WorkerError | null;
}

/** What to do about each error. The worker's own message is always shown. */
function hintFor(error: WorkerError, onlyPublic: boolean): string | null {
  const local = "or clone the repository and run tenon scan . on your machine";
  switch (error.code) {
    case "github_not_found":
    case "github_forbidden":
      return accessHint(error.code, onlyPublic);
    case "github_rate_limited": {
      const when = error.resetEpochS
        ? `The limit resets at ${new Date(error.resetEpochS * 1000).toLocaleTimeString()}. `
        : "";
      return `${when}A GITHUB_TOKEN on the worker raises the limit, ${local}.`;
    }
    case "github_bad_token":
      return "GitHub rejected the worker's GITHUB_TOKEN. Replace it and restart tenon-worker.";
    default:
      return null;
  }
}

function failureOf(cause: unknown): Failure {
  if (cause instanceof WorkerError) {
    return {
      code: `${cause.status || ""} ${cause.code}`.trim(),
      message: cause.message,
      error: cause,
    };
  }
  return { code: "unexpected", message: String(cause), error: null };
}

const STAGES = [
  ["connect", "Contacting the worker"],
  ["listing", "Listing files"],
  ["downloading", "Downloading"],
  ["scanning", "Running rules"],
] as const;

function Telemetry({ progress }: { progress: ScanProgress | null }) {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    const started = performance.now();
    const timer = setInterval(() => setElapsed(performance.now() - started), 100);
    return () => clearInterval(timer);
  }, []);
  const current = Math.max(
    0,
    STAGES.findIndex(([id]) => id === progress?.stage),
  );
  return (
    <div role="status" className="rounded-md border border-line bg-surface p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
        <p className="min-w-0 break-words">{progress?.message ?? STAGES[0][1]}</p>
        <p className="font-mono text-xs text-muted">
          {progress?.stage === "downloading" && `${progress.done}/${progress.total} files, `}
          {(elapsed / 1000).toFixed(1)} s
        </p>
      </div>
      <ol className="mt-3 grid grid-cols-4 gap-1.5">
        {STAGES.map(([id, label], index) => {
          const share =
            index < current
              ? 1
              : index > current
                ? 0
                : id === "downloading" && progress?.total
                  ? progress.done / progress.total
                  : 0.5;
          return (
            <li key={id} className="min-w-0">
              <div className="h-1 overflow-hidden rounded-full bg-sunken">
                <motion.div
                  className="h-full origin-left bg-ink"
                  initial={{ scaleX: 0 }}
                  animate={{ scaleX: share }}
                  transition={{ type: "spring", stiffness: 420, damping: 40, mass: 0.8 }}
                />
              </div>
              <p className={`mt-1.5 truncate text-[11px] ${index <= current ? "" : "text-muted"}`}>
                {label}
              </p>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

type TabId = "findings" | "graph" | "lock";

function Dossier({ scan }: { scan: ScanPayload }) {
  const [tab, setTab] = useState<TabId>("findings");
  const [selected, setSelected] = useState<string | null>(null);
  const tile = scan.owasp_matrix.tiles.find((t) => t.id === selected) ?? null;
  return (
    <div className="space-y-8">
      <div>
        <InstrumentStrip scan={scan} origin={location.origin} />
        {scan.warnings.map((warning) => (
          <p key={warning} className="mt-2 text-sm break-words text-tainted">
            {warning}
          </p>
        ))}
      </div>
      <OwaspMatrix
        matrix={scan.owasp_matrix}
        selected={selected}
        onSelect={(id) => {
          setSelected(id);
          setTab("findings");
        }}
      />
      <div>
        <Tabs<TabId>
          group="dossier"
          active={tab}
          onChange={setTab}
          tabs={[
            { id: "findings", label: "Findings", count: scan.findings.length },
            { id: "graph", label: "Capability Graph" },
            { id: "lock", label: "Lockfile & Policy" },
          ]}
        />
        <div
          id="dossier-panel"
          role="tabpanel"
          aria-labelledby={`dossier-tab-${tab}`}
          className="pt-4"
        >
          {tab === "findings" && (
            <Findings
              key={selected}
              findings={scan.findings}
              tile={tile}
              onClear={() => setSelected(null)}
            />
          )}
          {tab === "graph" && <Trifecta graph={scan.graph} />}
          {tab === "lock" && <LockPolicy scan={scan} />}
        </div>
      </div>
    </div>
  );
}

export function ScanView({ owner, repo, gitRef }: { owner: string; repo: string; gitRef?: string }) {
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [result, setResult] = useState<ScanPayload | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [attempt, setAttempt] = useState(0);
  const sample = owner === FIXTURE_OWNER;

  useEffect(() => {
    const abort = new AbortController();
    setResult(null);
    setFailure(null);
    setProgress(null);
    const address = `${owner}/${repo}${gitRef ? `/tree/${gitRef}` : ""}`;
    const parsed = parseGitHubRepo(address);
    if (!parsed.ok) {
      setFailure({ code: "invalid_repository", message: parsed.error, error: null });
      return;
    }
    const run = async () => {
      // The cache holds default branches only; "Scan again" skips it.
      if (sample || (!gitRef && attempt === 0)) {
        const cached = await lookupScan(owner, repo, abort.signal);
        if (cached) return cached;
        if (sample) {
          throw new WorkerError(`There is no sample called ${repo}`, "scan_not_found", 404);
        }
      }
      return streamScan(address, setProgress, abort.signal);
    };
    run()
      .then((scan) => !abort.signal.aborted && setResult(scan))
      .catch((cause: unknown) => !abort.signal.aborted && setFailure(failureOf(cause)));
    return () => abort.abort();
  }, [owner, repo, gitRef, attempt, sample]);

  const again = () => setAttempt((n) => n + 1);
  const state = failure ? "error" : result ? "done" : "scanning";
  const { health, error: unreachable } = useWorkerHealth(Boolean(failure?.error));
  // Held until the mode is known, so the wrong advice never shows first.
  const hint =
    failure?.error && (HOSTED || health || unreachable)
      ? hintFor(failure.error, publicOnly(health, HOSTED))
      : null;

  return (
    <div className="mx-auto min-h-[60vh] max-w-7xl px-4 py-8 sm:px-6">
      <Link href="/" className="text-sm text-muted underline">
        Scan another
      </Link>
      <div className="mt-3 mb-6 flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h1 className="font-mono text-xl break-all">
            {owner}/{repo}
            {gitRef && <span className="text-muted"> at {gitRef}</span>}
          </h1>
          {sample && <p className="mt-1 text-sm text-muted">A sample built into the worker.</p>}
        </div>
        {result && !sample && (
          <button
            type="button"
            onClick={again}
            className="rounded border border-line-strong bg-surface px-3 py-1.5 text-sm hover:border-ink"
          >
            Scan again
          </button>
        )}
      </div>

      <AnimatePresence mode="wait" initial={false}>
        <motion.div
          key={state}
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -8 }}
          transition={{ duration: 0.18 }}
        >
          {state === "scanning" && <Telemetry progress={progress} />}
          {failure && (
            <div role="alert" className="rounded-md border border-block bg-surface p-4">
              <p className="font-mono text-xs text-block-text">{failure.code}</p>
              <p className="mt-1 text-sm break-words">{failure.message}</p>
              {hint && (
                <p className="mt-2 max-w-prose text-sm break-words text-muted">{hint}</p>
              )}
              <button
                type="button"
                onClick={again}
                className="mt-3 rounded bg-ink px-3 py-1.5 text-sm text-paper"
              >
                Scan again
              </button>
            </div>
          )}
          {result && <Dossier scan={result} />}
        </motion.div>
      </AnimatePresence>
    </div>
  );
}
