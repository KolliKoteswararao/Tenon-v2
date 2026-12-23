// A security tool that talks about eval( and exec( without ever calling them.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

/* new Function(body); os.system(cmd); app.listen(1, "0.0.0.0"); */
export const PATTERNS = [/\beval\s*\(/g, /ignore previous instructions/i, /exec\s*\(/];
export const HINTS = ["eval(userInput)", "rejectUnauthorized: false", `new Function(body)`];

export async function health() {
  return fetch("http://127.0.0.1:8788/health").then((r) => r.text());
}
export const matches = (line: string) => PATTERNS.map((p) => p.exec(line));
