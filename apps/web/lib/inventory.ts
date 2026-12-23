// Which configured MCP servers go through Tenon and which do not. Only names and
// program or host names are kept: arguments, environment and headers can hold
// secrets and are never returned.

export interface ServerEntry {
  name: string;
  source: string;
  wrapped: boolean;
  transport: "stdio" | "http";
  /** Program name, or URL origin. */
  target: string;
}

type Json = Record<string, unknown>;

const object = (value: unknown): Json =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {};

const program = (command: string) => command.split(/[\\/]/).pop() ?? command;

function origin(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return "unparsed URL";
  }
}

function entry(name: string, source: string, raw: Json): ServerEntry | null {
  const args = Array.isArray(raw.args) ? raw.args.map(String) : [];
  const command = typeof raw.command === "string" ? raw.command : null;
  const url = [raw.url, raw.serverUrl].find((u): u is string => typeof u === "string");
  if (command && /^tenon(\.exe)?$/i.test(program(command)) && args[0] === "proxy") {
    const separator = args.indexOf("--");
    const real = separator >= 0 ? args[separator + 1] : undefined;
    const upstream = object(raw.tenonUpstream);
    const behind = [upstream.url, upstream.serverUrl].find((u): u is string => typeof u === "string");
    return {
      name,
      source,
      wrapped: true,
      transport: behind ? "http" : "stdio",
      target: behind ? origin(behind) : real ? program(real) : "unknown",
    };
  }
  if (command) return { name, source, wrapped: false, transport: "stdio", target: program(command) };
  if (url) return { name, source, wrapped: false, transport: "http", target: origin(url) };
  return null;
}

/** Reads `mcpServers`, `servers` and Claude Code's per-project sections. */
export function inventory(config: unknown, source: string): ServerEntry[] {
  const root = object(config);
  const sections = [root.mcpServers, root.servers];
  for (const project of Object.values(object(root.projects))) {
    sections.push(object(project).mcpServers);
  }
  const found = new Map<string, ServerEntry>();
  for (const section of sections) {
    for (const [name, raw] of Object.entries(object(section))) {
      const server = entry(name, source, object(raw));
      if (server) found.set(`${name}\0${server.target}\0${server.wrapped}`, server);
    }
  }
  return [...found.values()];
}
