// The web app's side of `/history` and `/undo`. Server only.
//
// The page presents the bridge token it already holds. It is forwarded only to
// a listener on the bridge port that proves it holds the same one.

import { holdsSecret, isDashboardPost } from "./bridge-token.ts";

const PAGE = 100;
/** An undo may wait for a server to make an inverse call. */
const UNDO_MS = 240_000;
const NO_STORE = { "cache-control": "no-store" };

const problem = (status: number, error: string) =>
  Response.json({ error }, { status, headers: NO_STORE });

async function admit(request: Request, bridge: string): Promise<string | Response> {
  if (!isDashboardPost(request.headers)) return problem(403, "Only the local dashboard may ask.");
  const token = /^Bearer ([0-9a-f]{64})$/.exec(request.headers.get("authorization") ?? "")?.[1];
  if (!token) return problem(401, "The bridge token from .tenon/bridge.token is required.");
  const proven = await holdsSecret(token, bridge);
  if (proven === null) return problem(502, "No tenon proxy answered on the bridge port.");
  if (!proven) return problem(502, "The listener on the bridge port does not hold this token.");
  return token;
}

async function forward(url: string, init: RequestInit): Promise<Response> {
  try {
    const answer = await fetch(url, { cache: "no-store", ...init });
    return new Response(await answer.text(), {
      status: answer.status,
      headers: { ...NO_STORE, "content-type": "application/json" },
    });
  } catch {
    return problem(502, "The proxy stopped answering. Check the history before trying again.");
  }
}

export async function relayHistory(request: Request, bridge: string): Promise<Response> {
  const token = await admit(request, bridge);
  if (typeof token !== "string") return token;
  return forward(`${bridge}/history?limit=${PAGE}`, {
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(10_000),
  });
}

/** One receipt at a time: the dashboard has no broader undo. */
export async function relayUndo(request: Request, bridge: string): Promise<Response> {
  const token = await admit(request, bridge);
  if (typeof token !== "string") return token;
  const body = (await request.json().catch(() => null)) as {
    receipt?: unknown;
    force?: unknown;
  } | null;
  if (typeof body?.receipt !== "string" || !body.receipt) return problem(400, "Name a receipt.");
  return forward(`${bridge}/undo`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ receipt: body.receipt, force: body.force === true }),
    signal: AbortSignal.timeout(UNDO_MS),
  });
}
