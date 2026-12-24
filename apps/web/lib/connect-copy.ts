// What the pages may say about private repositories.

export interface WorkerHealth {
  github_token: boolean;
  /** Absent from a worker built before the flag existed. */
  public_only?: boolean;
}

/** Whether private repositories are out of reach here, whatever token is set. */
export function publicOnly(health: WorkerHealth | null, hosted: boolean): boolean {
  return hosted || health?.public_only === true;
}

export function workerStatus(health: WorkerHealth, hosted: boolean): string {
  if (!health.github_token) {
    return "The worker has no GITHUB_TOKEN: public repositories only, 60 GitHub requests an hour.";
  }
  return publicOnly(health, hosted)
    ? "This worker scans public repositories only."
    : "The worker has a GITHUB_TOKEN. Private repositories it can read will scan.";
}

/** Shown beside a private repository in a connected account's list. */
export function privateNote(onlyPublic: boolean): string {
  return onlyPublic
    ? "Private — not scanned here. Run tenon scan . in a local clone."
    : "Private — requires GITHUB_TOKEN on worker or local tenon scan";
}
