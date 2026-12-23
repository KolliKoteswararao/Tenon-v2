"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { lookupScan, streamScan, WorkerError, type ScanProgress } from "@/lib/api";
import { FIXTURE_OWNER } from "@/lib/config";
import { parseGitHubRepo } from "@/lib/parse-github-repo";
import type { ScanPayload } from "@/lib/types";
import { FindingRow } from "./finding-row";

export function ScanView({ owner, repo, gitRef }: { owner: string; repo: string; gitRef?: string }) {
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [result, setResult] = useState<ScanPayload | null>(null);
  const [error, setError] = useState<{ message: string; code: string } | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const abort = new AbortController();
    setResult(null);
    setError(null);
    setProgress(null);
    const address = `${owner}/${repo}${gitRef ? `/tree/${gitRef}` : ""}`;
    const parsed = parseGitHubRepo(address);
    if (!parsed.ok) {
      setError({ message: parsed.error, code: "invalid_repository" });
      return;
    }
    const scan =
      owner === FIXTURE_OWNER
        ? lookupScan(owner, repo, abort.signal)
        : streamScan(address, setProgress, abort.signal);
    scan.then(setResult).catch((cause: unknown) => {
      if (abort.signal.aborted) return;
      setError(
        cause instanceof WorkerError
          ? { message: cause.message, code: `${cause.status || ""} ${cause.code}`.trim() }
          : { message: String(cause), code: "unexpected" },
      );
    });
    return () => abort.abort();
  }, [owner, repo, gitRef, attempt]);

  return (
    <div className="mx-auto min-h-[60vh] max-w-5xl px-4 py-10 sm:px-6">
      <Link href="/" className="text-sm text-muted underline">
        Scan another
      </Link>
      <h1 className="mt-3 font-mono text-xl break-all">
        {owner}/{repo}
        {gitRef && <span className="text-muted"> at {gitRef}</span>}
      </h1>

      {!result && !error && (
        <div aria-live="polite" className="mt-8">
          <p className="text-sm">
            {progress?.message ?? "Contacting the worker"}
            {progress && progress.total > 0 && (
              <span className="font-mono text-muted">
                {" "}
                {progress.done}/{progress.total}
              </span>
            )}
          </p>
          <div className="mt-2 h-px w-full bg-line">
            <div
              className="h-px bg-ink transition-[width]"
              style={{
                width: `${progress?.total ? (progress.done / progress.total) * 100 : 4}%`,
              }}
            />
          </div>
        </div>
      )}

      {error && (
        <div role="alert" className="mt-8 rounded-md border border-block bg-surface p-4">
          <p className="font-mono text-xs text-block-text">{error.code}</p>
          <p className="mt-1 text-sm break-words">{error.message}</p>
          <button
            type="button"
            onClick={() => setAttempt((n) => n + 1)}
            className="mt-3 rounded bg-ink px-3 py-1.5 text-sm text-paper"
          >
            Scan again
          </button>
        </div>
      )}

      {result && (
        <>
          <p className="mt-6 flex flex-wrap items-baseline gap-x-4 gap-y-1 text-sm">
            <span className="font-serif text-5xl">{result.grade}</span>
            <span className="font-mono">{result.score}/100</span>
            <span className="text-muted">
              {result.files_scanned} of {result.total_repo_files} files in {result.duration_ms} ms
            </span>
            {result.partial && (
              <span className="rounded border border-tainted px-1.5 text-xs text-tainted">
                Partial scan
              </span>
            )}
          </p>
          {result.warnings.map((warning) => (
            <p key={warning} className="mt-2 text-sm break-words text-tainted">
              {warning}
            </p>
          ))}
          <div className="mt-6 space-y-3">
            {result.findings.length === 0 && (
              <p className="text-sm">No findings. The static rules matched nothing here.</p>
            )}
            {result.findings.map((finding) => (
              <FindingRow
                key={`${finding.rule_id}:${finding.file_path}:${finding.line}:${finding.column}`}
                finding={finding}
              />
            ))}
          </div>
        </>
      )}
    </div>
  );
}
