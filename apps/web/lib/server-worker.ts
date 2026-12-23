// Server components reading the worker, so a worker that is down is an ordinary
// message on the page rather than a console error.

import { WORKER_URL } from "./config";

export type Loaded<T> = { ok: true; value: T } | { ok: false; error: string };

export async function fromWorker<T>(path: string): Promise<Loaded<T>> {
  try {
    const response = await fetch(`${WORKER_URL}${path}`, {
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
    });
    const body = (await response.json()) as T & { error?: { message?: string } };
    if (response.ok) return { ok: true, value: body };
    return { ok: false, error: body.error?.message ?? `The worker answered ${response.status}` };
  } catch {
    return {
      ok: false,
      error: `Could not reach tenon-worker at ${WORKER_URL}. Start it with: cargo run -p tenon-worker`,
    };
  }
}
