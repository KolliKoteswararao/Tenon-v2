import { HOSTED } from "@/lib/config";
import { relayHistory } from "@/lib/undo-relay";

export const dynamic = "force-dynamic";

/** The undo log, for the local dashboard. */
export async function POST(request: Request) {
  if (HOSTED) return new Response(null, { status: 404 });
  return relayHistory(request, "http://127.0.0.1:8789");
}
