import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import path from "node:path";
import { HOSTED } from "@/lib/config";
import { inventory, type ServerEntry } from "@/lib/inventory";
import { isLocalRequest } from "@/lib/local-request";

export const dynamic = "force-dynamic";

/** Where MCP clients keep their servers. The label is what the page shows. */
function locations(): [label: string, file: string][] {
  const home = homedir();
  const appData = process.env.APPDATA ?? path.join(home, "Library", "Application Support");
  const project = path.resolve(process.cwd(), "..", "..");
  return [
    ["project .mcp.json", path.join(project, ".mcp.json")],
    ["project .cursor/mcp.json", path.join(project, ".cursor", "mcp.json")],
    ["~/.claude.json", path.join(home, ".claude.json")],
    ["~/.cursor/mcp.json", path.join(home, ".cursor", "mcp.json")],
    ["Windsurf", path.join(home, ".codeium", "windsurf", "mcp_config.json")],
    ["Claude Desktop", path.join(appData, "Claude", "claude_desktop_config.json")],
  ];
}

/** Reads this machine's client configs, only when a local page asks. */
export async function POST(request: Request) {
  if (HOSTED) return new Response(null, { status: 404 });
  if (!isLocalRequest(request.headers)) {
    return Response.json(
      { error: "Local configs can only be read by the web app running on your own machine." },
      { status: 403 },
    );
  }
  const servers: ServerEntry[] = [];
  const read: string[] = [];
  const unreadable: string[] = [];
  for (const [label, file] of locations()) {
    try {
      const text = await readFile(file, "utf8");
      servers.push(...inventory(JSON.parse(text.replace(/^\uFEFF/, "")), label));
      read.push(label);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") unreadable.push(label);
    }
  }
  return Response.json({ servers, read, unreadable });
}
