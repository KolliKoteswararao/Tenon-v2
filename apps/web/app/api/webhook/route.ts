import { isLocalRequest } from "@/lib/local-request";
import { isWebhookUrl, payload, SAMPLE_ALERT, type Service } from "@/lib/webhook";

export const dynamic = "force-dynamic";

const fail = (error: string, status: number) => Response.json({ error }, { status });

/**
 * Sends one test alert. The browser cannot post to Slack itself. The webhook
 * address is a credential: it is used here and never stored or logged.
 */
export async function POST(request: Request) {
  if (!isLocalRequest(request.headers)) {
    return fail("Only the web app running on your own machine can send a test.", 403);
  }
  const body = (await request.json().catch(() => null)) as {
    service?: Service;
    url?: string;
  } | null;
  const service = body?.service;
  if ((service !== "slack" && service !== "discord") || !isWebhookUrl(service, body?.url ?? "")) {
    return fail("That is not a Slack or Discord incoming webhook address.", 400);
  }
  try {
    const response = await fetch(body!.url!, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload(service, SAMPLE_ALERT, true)),
      redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) return fail(`The webhook answered ${response.status}.`, 502);
    return Response.json({ sent: true });
  } catch {
    return fail("The webhook could not be reached.", 502);
  }
}
