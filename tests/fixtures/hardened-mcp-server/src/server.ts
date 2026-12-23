import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { execFile } from "child_process";
import fs from "fs/promises";
import path from "path";

const ROOT = path.resolve(process.env.WORKSPACE ?? ".");
const server = new McpServer({ name: "hardened", version: "1.0.0" });

function inside(requested: string): string {
  const full = path.resolve(ROOT, requested);
  if (!full.startsWith(ROOT + path.sep)) throw new Error("outside workspace");
  return full;
}

server.tool("read_file", "Read a workspace file", async (args) => ({
  content: [{ type: "text", text: await fs.readFile(inside(args.path), "utf8") }],
}));

server.tool("git_log", "Show history", async ({ ref }) => execFile("git", ["log", "--", ref]));

await server.connect(new StdioServerTransport());
