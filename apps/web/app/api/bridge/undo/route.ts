import { HOSTED } from "@/lib/config";
import { relayUndo } from "@/lib/undo-relay";

export const dynamic = "force-dynamic";

/** Rolls back one receipt, for the local dashboard. */
export async function POST(request: Request) {
  if (HOSTED) return new Response(null, { status: 404 });
  return relayUndo(request, "http://127.0.0.1:8789");
}
