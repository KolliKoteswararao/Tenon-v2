import { WORKER_DOWN, WORKER_URL } from "./config";
import type { WorkerHealth } from "./connect-copy";
import { readWithStall } from "./stream";
import type { ConfigAudit, Scenario, ScenarioId, ScanPayload } from "./types";

export class WorkerError extends Error {
  readonly code: string;
  readonly status: number;
  /** When a GitHub rate limit lifts, in seconds since the epoch. */
  readonly resetEpochS: number | null;
  constructor(message: string, code: string, status: number, resetEpochS: number | null = null) {
    super(message);
    this.code = code;
    this.status = status;
    this.resetEpochS = resetEpochS;
  }
}

/** `fetch` to the worker, turning every failure into a `WorkerError` that says why. */
async function call(path: string, init?: RequestInit): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(`${WORKER_URL}${path}`, init);
  } catch (cause) {
    if (init?.signal?.aborted) throw cause;
    throw new WorkerError(WORKER_DOWN, "worker_unreachable", 0);
  }
  if (response.ok) return response;
  const body = (await response.json().catch(() => null)) as {
    error?: { code?: string; message?: string };
  } | null;
  throw new WorkerError(
    body?.error?.message ?? `The worker answered ${response.status}`,
    body?.error?.code ?? "unknown",
    response.status,
  );
}

export async function simulate(scenario: ScenarioId, signal?: AbortSignal): Promise<Scenario> {
  const response = await call("/v1/simulate", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ scenario }),
    signal,
  });
  const body = (await response.json()) as { scenarios: Scenario[] };
  const found = body.scenarios[0];
  if (!found) throw new WorkerError("The worker returned no scenario", "empty", 200);
  return found;
}

export async function analyzeConfig(text: string): Promise<ConfigAudit> {
  const response = await call("/v1/analyze/config", { method: "POST", body: text });
  return (await response.json()) as ConfigAudit;
}

/** The worker's cached scan, or null when it has none. */
export async function lookupScan(
  owner: string,
  repo: string,
  signal: AbortSignal,
): Promise<ScanPayload | null> {
  const path = `/v1/scans/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}?optional=true`;
  return (await (await call(path, { signal })).json()) as ScanPayload | null;
}

export async function workerHealth(signal: AbortSignal): Promise<WorkerHealth> {
  return (await (await call("/health", { signal })).json()) as WorkerHealth;
}

export interface ScanProgress {
  stage: string;
  done: number;
  total: number;
  message: string;
}

/** `POST /v1/scan/stream`: server-sent `progress` events, then `result` or `error`. */
export async function streamScan(
  repo: string,
  onProgress: (progress: ScanProgress) => void,
  signal: AbortSignal,
): Promise<ScanPayload> {
  const response = await call("/v1/scan/stream", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ repo }),
    signal,
  });
  const reader = response.body?.pipeThrough(new TextDecoderStream()).getReader();
  if (!reader) throw new WorkerError("The worker sent an empty stream", "empty", 200);
  let buffer = "";
  for (;;) {
    const { value, done } = await readWithStall(reader).catch((cause: Error) => {
      if (signal.aborted) throw cause;
      throw new WorkerError(cause.message, "stream_interrupted", 0);
    });
    if (done) break;
    buffer += value.replace(/\r/g, "");
    let end: number;
    while ((end = buffer.indexOf("\n\n")) >= 0) {
      const lines = buffer.slice(0, end).split("\n");
      buffer = buffer.slice(end + 2);
      const name = lines.find((l) => l.startsWith("event:"))?.slice(6).trim();
      const data = lines
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).trimStart())
        .join("\n");
      if (!name || !data) continue;
      if (name === "progress") onProgress(JSON.parse(data) as ScanProgress);
      if (name === "result") return JSON.parse(data) as ScanPayload;
      if (name === "error") {
        const error = JSON.parse(data) as {
          code: string;
          message: string;
          status: number;
          reset_epoch_s: number | null;
        };
        throw new WorkerError(error.message, error.code, error.status, error.reset_epoch_s);
      }
    }
  }
  throw new WorkerError("The scan stream ended without a result", "truncated", 200);
}
