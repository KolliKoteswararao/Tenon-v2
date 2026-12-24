"use client";

import { useEffect, useState } from "react";
import { workerHealth } from "@/lib/api";
import type { WorkerHealth } from "@/lib/connect-copy";

/** The worker's own account of itself. Nothing is asked until `enabled`. */
export function useWorkerHealth(enabled = true) {
  const [health, setHealth] = useState<WorkerHealth | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!enabled) return;
    const abort = new AbortController();
    workerHealth(abort.signal)
      .then(setHealth)
      .catch((cause: Error) => !abort.signal.aborted && setError(cause.message));
    return () => abort.abort();
  }, [enabled]);
  return { health, error };
}
