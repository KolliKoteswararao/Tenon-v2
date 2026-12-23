"use client";

import { Snippet } from "../code";
import { ConfigInput, ConfigResults, useConfigAudit } from "../config-analyzer";
import { Topology } from "./topology";

const COMMANDS = `# Install once, from the Tenon source folder
cargo install --locked --path crates/tenon-cli

# Route every server in .mcp.json through the proxy (skip if you
# replaced the file with the wrapped download)
tenon wrap --config .mcp.json

# Start each server once and pin its real tools
tenon lock`;

export function ClientConfigConnector() {
  const state = useConfigAudit();
  return (
    <div className="space-y-6">
      <div className="max-w-3xl">
        <h2 className="font-serif text-2xl">Wrap your MCP client</h2>
        <p className="mt-1 mb-3 text-sm text-muted">
          For Claude Code, Cursor and Windsurf. Each server in the file is put behind tenon proxy.
        </p>
        <ConfigInput state={state} />
      </div>
      {state.audit && (
        <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <div className="min-w-0 space-y-3 lg:order-2">
            <Topology audit={state.audit} />
            <Snippet title="Terminal" code={COMMANDS} lang="bash" />
          </div>
          <div className="min-w-0">
            <ConfigResults audit={state.audit} />
          </div>
        </div>
      )}
    </div>
  );
}
