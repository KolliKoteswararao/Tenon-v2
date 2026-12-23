import path from "node:path";
import { isDashboardPost, readBridgeToken } from "@/lib/bridge-token";
import { HOSTED } from "@/lib/config";

export const dynamic = "force-dynamic";

const NO_STORE = { "cache-control": "no-store" };

/** Gives the local dashboard the secret that lets it watch and answer `HOLD`s. */
export async function POST(request: Request) {
  if (HOSTED) return new Response(null, { status: 404 });
  if (!isDashboardPost(request.headers)) {
    return Response.json({ error: "Only the local dashboard may ask." }, { status: 403 });
  }
  const file =
    process.env.TENON_BRIDGE_TOKEN_FILE ??
    path.resolve(process.cwd(), "..", "..", ".tenon", "bridge.token");
  const found = await readBridgeToken(file, "http://127.0.0.1:8789");
  return found.ok
    ? Response.json({ token: found.token }, { headers: NO_STORE })
    : Response.json({ error: found.error }, { status: 409, headers: NO_STORE });
}
