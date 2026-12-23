// Every file and command here matches what the Rust binaries accept today.
import type { Lang } from "@/lib/shiki";

export interface Part {
  id: string;
  /** Short label on the schematic node. */
  name: string;
  detail: string;
  file: string;
  lang: Lang;
  code: string;
}

export const CLIENT: Part[] = [
  {
    id: "config",
    name: ".mcp.json",
    detail: "What you have today",
    file: ".mcp.json",
    lang: "json",
    code: `{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}`,
  },
  {
    id: "wrap",
    name: "tenon wrap",
    detail: "Rewrites each entry",
    file: "Terminal",
    lang: "bash",
    code: `tenon wrap          # route every server through the proxy
tenon lock          # pin each tool's hash into mcp-lock.json
tenon doctor        # check the setup`,
  },
  {
    id: "proxy",
    name: "tenon proxy",
    detail: "Runs beside your agent",
    file: ".mcp.json after wrapping (paths shortened)",
    lang: "json",
    code: `{
  "mcpServers": {
    "files": {
      "command": "tenon",
      "args": [
        "proxy", "--server", "files",
        "--config", ".mcp.json",
        "--lock", "mcp-lock.json",
        "--policy", "tenon.toml",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}`,
  },
];

export const SERVER: Part[] = [
  {
    id: "client",
    name: "Signed clients",
    detail: "Your developers' proxies",
    file: "tenon.toml on each laptop",
    lang: "toml",
    code: `# The shield's key is pinned here, never learned from the network.
[servers.db.shield]
public_key = "<printed when tenon shield starts>"
client_id  = "claude-code-laptop"
key_file   = ".tenon/client.key"   # tenon keygen`,
  },
  {
    id: "shield",
    name: "tenon shield :8790",
    detail: "The only published port",
    file: "shield.toml",
    lang: "toml",
    code: `listen   = "0.0.0.0:8790"
upstream = "http://mcp:3000/mcp"
mode     = "enforce"
drift    = "strict"

[guard]
allowed_hosts = ["shield.internal:8790"]

[sql]
dialect = "postgres"

[clients."claude-code-laptop"]
public_key = "<from tenon keygen on the laptop>"`,
  },
  {
    id: "upstream",
    name: "MCP server :3000",
    detail: "Not published",
    file: "docker-compose.yml",
    lang: "yaml",
    code: `# The shield image ships with packaging (Phase 7). Until then, run
# \`tenon shield --config shield.toml\` on a host in the same network.
services:
  shield:
    image: your-registry/tenon-shield
    command: ["shield", "--config", "/etc/tenon/shield.toml"]
    volumes: ["./shield.toml:/etc/tenon/shield.toml:ro"]
    ports: ["8790:8790"]
    networks: [edge, private]
  mcp:
    image: your-registry/your-mcp-server
    expose: ["3000"]          # no "ports:", so nothing outside reaches it
    networks: [private]
networks:
  edge: {}
  private:
    internal: true`,
  },
];
