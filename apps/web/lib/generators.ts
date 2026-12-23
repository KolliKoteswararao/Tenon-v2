// The files the connectors hand out. Pure functions of the form values, so each
// preview is exactly what gets downloaded.

export type Dialect = "postgres" | "mysql" | "sqlite";
export type Mode = "audit" | "enforce";

export interface ShieldForm {
  upstream: string;
  dialect: Dialect;
  mode: Mode;
  idleMinutes: number;
  lifetimeMinutes: number;
  clientId: string;
  /** Hex public key printed by `tenon keygen`; empty until the user has one. */
  clientKey: string;
}

export const SHIELD_DEFAULTS: ShieldForm = {
  upstream: "http://127.0.0.1:3000/mcp",
  dialect: "postgres",
  mode: "enforce",
  idleMinutes: 30,
  lifetimeMinutes: 120,
  clientId: "tenon-proxy",
  clientKey: "",
};

/** A TOML basic string. JSON escaping is a subset TOML accepts. */
const quoted = (text: string) => JSON.stringify(text);
/** A TOML table key, bare when it can be. */
const tableKey = (text: string) => (/^[A-Za-z0-9_-]+$/.test(text) ? text : quoted(text));

export const isPublicKey = (text: string) => /^[0-9a-fA-F]{64}$/.test(text);

export function shieldWarnings(form: ShieldForm): string[] {
  const warnings: string[] = [];
  let url: URL | null = null;
  try {
    url = new URL(form.upstream);
  } catch {
    warnings.push("The upstream is not a URL, for example http://mcp:3000/mcp.");
  }
  if (url && ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)) {
    warnings.push(
      "Inside Docker, a loopback upstream is the shield's own container. Use the upstream's service name, or host.docker.internal for a server on this machine.",
    );
  }
  if (form.clientKey && !isPublicKey(form.clientKey)) {
    warnings.push("A public key is 64 hexadecimal characters, as printed by tenon keygen.");
  }
  if (!form.clientKey) {
    warnings.push("Until a client public key is added, the shield refuses every client.");
  }
  if (form.lifetimeMinutes < form.idleMinutes) {
    warnings.push("The maximum session life is shorter than the idle timeout.");
  }
  return warnings;
}

export function shieldToml(form: ShieldForm): string {
  const client = tableKey(form.clientId || "tenon-proxy");
  const entry = isPublicKey(form.clientKey)
    ? `[clients.${client}]\npublic_key = ${quoted(form.clientKey)}`
    : `# [clients.${client}]\n# public_key = "<client public key from tenon keygen>"`;
  return `# shield.toml. Paths are relative to this file.
listen = "0.0.0.0:8790"
upstream = ${quoted(form.upstream)}
# Content policy. The handshake is required in both modes.
mode = ${quoted(form.mode)}
drift = "quarantine"
key_file = ".tenon/shield.key"
receipts = ".tenon/shield-receipts.db"
# Add lock_file = "mcp-lock.json" once you have pinned the upstream's tools.

[guard]
# Loopback names for port 8790 are always accepted. List other Host values here.
allowed_hosts = []

[sql]
dialect = ${quoted(form.dialect)}
read_only = true

[session]
idle_timeout_secs = ${Math.max(1, Math.round(form.idleMinutes * 60))}
max_lifetime_secs = ${Math.max(1, Math.round(form.lifetimeMinutes * 60))}

${entry}
`;
}

export function setupScript(form: ShieldForm): string {
  const client = tableKey(form.clientId || "tenon-proxy");
  return `#!/usr/bin/env sh
# Run once, in the folder that holds shield.toml.
set -eu

# 1. The client's identity. Paste its public key into the form or shield.toml.
tenon keygen --out .tenon/client.key

# 2. The shield's identity. Its public key goes into the client's tenon.toml:
#
#    [servers.<name in .mcp.json>.shield]
#    client_id  = ${quoted(client)}
#    key_file   = ".tenon/client.key"
#    public_key = "<shield public key printed below>"
tenon keygen --out .tenon/shield.key

# 3. Start the shield.
docker compose up --build -d
`;
}

export function composeYaml(source: string): string {
  const context = source.trim() || "<git URL of your Tenon repository>";
  return `# The MCP server behind the shield must not publish a port of its own:
# 8790 is the only way in.
services:
  tenon-shield:
    build:
      context: ${JSON.stringify(context)}
      dockerfile_inline: |
        FROM rust:1.89-slim-bookworm AS build
        RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake
        WORKDIR /src
        COPY . .
        RUN cargo build --release --locked -p tenon-cli
        FROM debian:bookworm-slim
        RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates
        COPY --from=build /src/target/release/tenon /usr/local/bin/tenon
    command: ["tenon", "shield", "--config", "/etc/tenon/shield.toml"]
    ports:
      - "127.0.0.1:8790:8790"
    volumes:
      - ./:/etc/tenon
    extra_hosts:
      - "host.docker.internal:host-gateway"
    restart: unless-stopped
`;
}

/** What is left without a shield: the proxy guarding its own side. */
export function clientOnlyPolicy(mode: Mode): string {
  return `# tenon.toml. No shield, so no handshake: the proxy pins schemas, tracks taint
# and sandboxes paths on the client side only.
[proxy]
mode = ${quoted(mode)}
bridge = "127.0.0.1:8789"

[lock]
drift = "quarantine"

[sandbox]
workspace_root = "."
deny_paths = [".env", ".ssh", ".aws", ".bashrc", ".zshrc", ".git/hooks"]
`;
}

export function workflowYaml(source: string): string {
  const url = source.trim() || "<git URL of your Tenon repository>";
  return `name: Tenon
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: Install tenon
        run: cargo install --locked --git ${url} tenon-cli
      # Exits 1 on a critical or high finding, which fails the job.
      - name: Scan
        run: tenon scan . --sarif > tenon.sarif
      - name: Show findings in the Security tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: tenon.sarif
`;
}

export function badgeMarkdown(origin: string, owner: string, repo: string): string {
  const path = `${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  return `[![Tenon grade](${origin}/api/badge/${path})](${origin}/scan/${path})`;
}
