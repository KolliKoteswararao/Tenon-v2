export type Credential = { token: string } | { username: string };

/** `null` for anything that is not exactly a stored credential. */
export function parseCredential(raw: string | null): Credential | null {
  try {
    const value = JSON.parse(raw ?? "null") as { token?: unknown; username?: unknown } | null;
    if (typeof value?.token === "string") return { token: value.token };
    if (typeof value?.username === "string") return { username: value.username };
  } catch {
    // Not JSON: treated as nothing stored.
  }
  return null;
}
