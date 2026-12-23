import { HOSTED } from "@/lib/config";

export const dynamic = "force-dynamic";

const BRIDGE = "http://127.0.0.1:8789/health";

/**
 * Looks for a local `tenon proxy` from the server side. A browser logs a failed
 * connection as a console error even when "not running" is a normal answer.
 */
export async function GET() {
  if (HOSTED) return new Response(null, { status: 404 });
  try {
    const response = await fetch(BRIDGE, { cache: "no-store", signal: AbortSignal.timeout(1500) });
    const body = (await response.json()) as { service?: string; pending_holds?: number };
    const running = response.ok && body.service === "tenon-proxy";
    return Response.json({ running, pendingHolds: body.pending_holds ?? 0 });
  } catch {
    return Response.json({ running: false, pendingHolds: 0 });
  }
}
