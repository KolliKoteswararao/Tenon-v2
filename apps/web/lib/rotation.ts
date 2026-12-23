// The `shield.toml` entry for a key rotation, and the key id of a public key.

import { isPublicKey } from "./generators.ts";

export interface Rotation {
  clientId: string;
  oldKey: string;
  newKey: string;
  graceHours: number;
  /** The old key leaked: refuse it now instead of letting it retire. */
  compromised: boolean;
}

const tableKey = (text: string) => (/^[A-Za-z0-9_-]+$/.test(text) ? text : JSON.stringify(text));

/** `null` until both keys are 64 hex characters and differ. */
export function rotationToml(form: Rotation, nowMs: number): string | null {
  const { oldKey, newKey } = form;
  if (!isPublicKey(oldKey) || !isPublicKey(newKey)) return null;
  if (oldKey.toLowerCase() === newKey.toLowerCase()) return null;
  const head = `[clients.${tableKey(form.clientId || "tenon-proxy")}]\npublic_key = "${newKey}"`;
  if (form.compromised) return `${head}\nrevoked = ["${oldKey}"]\n`;
  const until = nowMs + Math.max(0, Math.round(form.graceHours * 3_600_000));
  return `${head}\nprevious = [{ public_key = "${oldKey}", accept_until_ms = ${until} }]\n`;
}

/** The first 16 hex characters of the SHA-256 of the raw key, as the shield computes it. */
export async function keyId(publicKey: string): Promise<string | null> {
  if (!isPublicKey(publicKey)) return null;
  const raw = Uint8Array.from(publicKey.match(/../g) ?? [], (pair) => parseInt(pair, 16));
  return (await sha256Hex(raw)).slice(0, 16);
}

export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}
