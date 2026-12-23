import { badgeSvg } from "@/lib/badge";
import { WORKER_URL } from "@/lib/config";
import { parseGitHubRepo } from "@/lib/parse-github-repo";

export const dynamic = "force-dynamic";

function svg(body: string, maxAge: number): Response {
  return new Response(body, {
    headers: {
      "content-type": "image/svg+xml; charset=utf-8",
      "cache-control": maxAge ? `public, max-age=${maxAge}` : "no-store",
    },
  });
}

/**
 * Reports the worker's last scan. It never starts one: anyone can load an image,
 * and a scan spends GitHub quota. Always 200, so a README shows the reason.
 */
export async function GET(
  _request: Request,
  { params }: { params: Promise<{ owner: string; repo: string }> },
) {
  const { owner, repo } = await params;
  if (!parseGitHubRepo(`${owner}/${repo}`).ok) return svg(badgeSvg("?", "not a repository"), 0);
  try {
    const path = `/v1/scans/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}?optional=true`;
    const response = await fetch(`${WORKER_URL}${path}`, {
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) return svg(badgeSvg("?", "unavailable"), 0);
    const scan = (await response.json()) as {
      grade: string;
      score: number;
      partial: boolean;
    } | null;
    if (!scan) return svg(badgeSvg("?", "not scanned"), 0);
    const detail = `${scan.score}/100${scan.partial ? " partial" : ""}`;
    return svg(badgeSvg(scan.grade, detail), 300);
  } catch {
    return svg(badgeSvg("?", "unavailable"), 0);
  }
}
