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
  // A visitor can neither set a token nor raise the operator's limit.
  if (hosted) return "This scanner reads public repositories only.";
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

/** What to try when GitHub would not hand a repository over. */
export function accessHint(
  code: "github_not_found" | "github_forbidden",
  onlyPublic: boolean,
): string {
  const local = "or clone the repository and run tenon scan . on your machine";
  if (onlyPublic) {
    const lead = code === "github_not_found" ? "Check the spelling." : "GitHub refused this one.";
    return `${lead} The hosted scanner only scans public repositories: for a private one, run tenon scan . locally in a clone.`;
  }
  return code === "github_not_found"
    ? `Check the spelling. If the repository is private, set GITHUB_TOKEN where tenon-worker runs and restart it, ${local}.`
    : `The worker's token is not allowed to read this repository. Private and SSO-protected repositories need a token with access, ${local}.`;
}

export interface ScanError {
  code: string;
  message: string;
  /** When a rate limit lifts, in seconds since the epoch. */
  resetEpochS: number | null;
}

/**
 * What the scan page says when a scan fails: what happened, then what to try.
 * The worker words its errors for whoever runs it, so a hosted page rewrites
 * the ones that speak of the token.
 */
export function scanFailure(
  error: ScanError,
  {
    name,
    ref,
    hosted,
    onlyPublic,
  }: { name: string; ref?: string; hosted: boolean; onlyPublic: boolean },
): { message: string; hint: string | null } {
  const local = "clone the repository and run tenon scan . on your machine";
  const reset = error.resetEpochS
    ? new Date(error.resetEpochS * 1000).toLocaleTimeString()
    : null;
  const say = (message: string, hint: string | null = null) => ({
    message: hosted ? message : error.message,
    hint,
  });
  switch (error.code) {
    case "github_not_found":
      return say(
        `GitHub has no public repository called ${name}${ref ? `, or it has no branch or tag called ${ref}` : ""}.`,
        accessHint(error.code, onlyPublic),
      );
    case "github_forbidden":
      return say(`GitHub refused to show ${name}.`, accessHint(error.code, onlyPublic));
    case "github_rate_limited":
      return say(
        `The shared GitHub limit is used up. ${reset ? `It resets at ${reset}.` : "Try again later."}`,
        hosted
          ? `You can also ${local}.`
          : `${reset ? `The limit resets at ${reset}. ` : ""}A GITHUB_TOKEN on the worker raises the limit, or ${local}.`,
      );
    case "github_bad_token":
      return say(
        "The scanner can’t reach GitHub right now. Try again later.",
        hosted
          ? null
          : "GitHub rejected the worker's GITHUB_TOKEN. Replace it and restart tenon-worker.",
      );
    default:
      return { message: error.message, hint: null };
  }
}
