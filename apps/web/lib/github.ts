// Direct browser calls to GitHub's REST API for the repository picker.

export interface GitHubAccount {
  login: string;
  avatar_url: string;
}

export interface GitHubRepo {
  full_name: string;
  private: boolean;
  description: string | null;
  pushed_at: string | null;
}

export interface Connection {
  account: GitHubAccount;
  repos: GitHubRepo[];
  /** True when the account has more repositories than were listed. */
  truncated: boolean;
}

const MAX_PAGES = 5;

/** GitHub refused the token itself: a stored one is worthless from now on. */
export class BadCredentialError extends Error {}

async function get<T>(path: string, token: string | null): Promise<T> {
  const headers: Record<string, string> = { accept: "application/vnd.github+json" };
  if (token) headers.authorization = `Bearer ${token}`;
  let response: Response;
  try {
    response = await fetch(`https://api.github.com${path}`, { headers });
  } catch {
    throw new Error("Could not reach api.github.com. Check your network connection.");
  }
  if (response.ok) return (await response.json()) as T;
  const body = (await response.json().catch(() => null)) as { message?: string } | null;
  if (response.status === 401) {
    throw new BadCredentialError("GitHub rejected this token (401). Sign in again or create a new one.");
  }
  if (response.status === 404) throw new Error("GitHub has no user with that name (404).");
  if (response.headers.get("x-ratelimit-remaining") === "0") {
    const reset = Number(response.headers.get("x-ratelimit-reset")) * 1000;
    throw new Error(
      `GitHub rate limit reached. It resets at ${new Date(reset).toLocaleTimeString()}. A token raises the limit.`,
    );
  }
  throw new Error(`GitHub ${response.status}: ${body?.message ?? response.statusText}`);
}

/** Lists repositories for a token, or the public ones of a username. */
export async function connect(input: { token: string } | { username: string }): Promise<Connection> {
  const token = "token" in input ? input.token : null;
  const base = "token" in input ? "/user" : `/users/${encodeURIComponent(input.username)}`;
  const account = await get<GitHubAccount>(base, token);
  const repos: GitHubRepo[] = [];
  let truncated = false;
  for (let page = 1; page <= MAX_PAGES; page++) {
    const batch = await get<GitHubRepo[]>(
      `${base}/repos?per_page=100&sort=pushed&page=${page}`,
      token,
    );
    repos.push(...batch);
    if (batch.length < 100) break;
    truncated = page === MAX_PAGES;
  }
  return { account, repos, truncated };
}
