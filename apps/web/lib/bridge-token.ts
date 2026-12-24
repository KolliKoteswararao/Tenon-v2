// The bridge secret, read for the local dashboard. Server only.

import { createHash, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { isLocalRequest } from "./local-request.ts";

const sha = (text: string) => createHash("sha256").update(text).digest("hex");

export type BridgeToken = { ok: true; token: string } | { ok: false; error: string };

/**
 * Stricter than `isLocalRequest`: a browser's own same-origin POST, so that a
 * tool that can only fetch a URL never receives the secret.
 */
export function isDashboardPost(headers: Headers): boolean {
  return (
    isLocalRequest(headers) &&
    headers.get("origin") !== null &&
    headers.get("sec-fetch-site") === "same-origin"
  );
}

/**
 * Whether whatever listens at `bridge` can prove it holds `token`, without being
 * sent it. `null` if nothing answered.
 */
export async function holdsSecret(token: string, bridge: string): Promise<boolean | null> {
  const nonce = randomBytes(16).toString("hex");
  try {
    const response = await fetch(`${bridge}/health?challenge=${nonce}`, {
      cache: "no-store",
      signal: AbortSignal.timeout(1500),
    });
    const body = (await response.json()) as { proof?: string };
    return body.proof === sha(`${token}\nhealth\n${nonce}\n${sha("")}`);
  } catch {
    return null;
  }
}

/**
 * Reads `file`, and hands the secret over only if whatever listens at `bridge`
 * proves that it holds the same one. A browser would otherwise present it to
 * anything that took the port.
 */
export async function readBridgeToken(file: string, bridge: string): Promise<BridgeToken> {
  let token: string;
  try {
    token = (await readFile(file, "utf8")).trim();
  } catch {
    return {
      ok: false,
      error: `No bridge token at ${file}. If the proxy runs in another folder, set TENON_BRIDGE_TOKEN_FILE or paste the token.`,
    };
  }
  if (!/^[0-9a-f]{64}$/.test(token)) return { ok: false, error: `${file} is not a bridge token.` };
  const proven = await holdsSecret(token, bridge);
  if (proven === null) return { ok: false, error: "No tenon proxy answered on the bridge port." };
  if (proven) return { ok: true, token };
  return {
    ok: false,
    error: `The running proxy uses a different token than ${file}. Set TENON_BRIDGE_TOKEN_FILE to its .tenon/bridge.token, or paste it.`,
  };
}
