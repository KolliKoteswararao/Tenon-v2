"use client";

import { Download } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { analyzeConfig } from "@/lib/api";
import { HOSTED } from "@/lib/config";
import { download } from "@/lib/download";
import type { ConfigAudit } from "@/lib/types";
import { Snippet } from "./code";
import { findingKey, FindingCard } from "./finding-card";

const EXAMPLE = `{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
    },
    "reports": {
      "url": "http://reports.example.com/mcp",
      "headers": { "Authorization": "Bearer 8f3a91c2d7e64b05a1f9c3e28d47b6aa" }
    }
  }
}`;

export function useConfigAudit() {
  const [text, setText] = useState("");
  const [audit, setAudit] = useState<ConfigAudit | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setAudit(await analyzeConfig(text));
    } catch (cause) {
      setAudit(null);
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  };
  const edit = (next: string) => {
    setText(next);
    setAudit(null);
    setError(null);
  };
  return { text, edit, audit, error, busy, run };
}

type State = ReturnType<typeof useConfigAudit>;

const MAX_CONFIG_BYTES = 256 * 1024;

export function ConfigInput({ state }: { state: State }) {
  const load = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > MAX_CONFIG_BYTES) {
      toast.error(`${file.name} is over 256 KB, too large for an MCP configuration.`);
      return;
    }
    state.edit(await file.text());
  };
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        void state.run();
      }}
    >
      <label htmlFor="mcp-json" className="sr-only">
        Contents of .mcp.json
      </label>
      <textarea
        id="mcp-json"
        value={state.text}
        onChange={(e) => state.edit(e.target.value)}
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          if (!e.dataTransfer.files.length) return;
          e.preventDefault();
          void load(e.dataTransfer.files[0]);
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && state.text.trim()) void state.run();
        }}
        rows={8}
        spellCheck={false}
        data-lenis-prevent
        placeholder={'Paste or drop .mcp.json or .cursor/mcp.json\n{ "mcpServers": { … } }'}
        className="block w-full resize-y rounded border border-line-strong bg-paper p-3 font-mono text-xs leading-relaxed outline-none focus:border-ink"
      />
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <button
          type="submit"
          disabled={state.busy || !state.text.trim()}
          className="rounded bg-ink px-4 py-2 text-sm text-paper disabled:opacity-40"
        >
          {state.busy ? "Auditing…" : "Audit config"}
        </button>
        <button type="button" onClick={() => state.edit(EXAMPLE)} className="text-sm underline">
          Use an example
        </button>
        <label className="cursor-pointer text-sm underline focus-within:outline-2 focus-within:outline-ink">
          Choose a file
          <input
            type="file"
            accept=".json,application/json"
            className="sr-only"
            onChange={(e) => {
              void load(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
        </label>
        <span className="text-xs text-muted">
          {HOSTED
            ? "Sent to Tenon’s scan server and not stored. Remove secrets first."
            : "Sent to your worker only. Nothing is stored."}
        </span>
      </div>
      {state.error && (
        <p role="alert" className="mt-3 text-sm break-words text-block-text">
          {state.error}
        </p>
      )}
    </form>
  );
}

export function ConfigResults({ audit }: { audit: ConfigAudit }) {
  const files = [
    [".mcp.json", audit.wrapped_mcp_json],
    ["tenon.toml", audit.tenon_toml],
    ["mcp-lock.json", audit.mcp_lock_json],
  ] as const;
  const count = audit.findings.length;
  return (
    <div aria-live="polite" className="space-y-3">
      <p className="text-sm">
        <span className="font-serif text-3xl">{audit.grade}</span>{" "}
        <span className="font-mono">{audit.score}/100</span>, {count}{" "}
        {count === 1 ? "finding" : "findings"} across {audit.wrapped_servers.length}{" "}
        {audit.wrapped_servers.length === 1 ? "server" : "servers"}
      </p>
      {audit.findings.map((finding) => (
        <FindingCard key={findingKey(finding)} finding={finding} />
      ))}
      {audit.warnings.map((warning) => (
        <p key={warning} className="text-sm text-tainted">
          {warning}
        </p>
      ))}
      <Snippet title=".mcp.json, wrapped by Tenon" code={audit.wrapped_mcp_json} lang="json" />
      <div className="flex flex-wrap gap-2">
        {files.map(
          ([name, content]) =>
            content && (
              <button
                key={name}
                type="button"
                onClick={() => download(name, content)}
                className="flex items-center gap-2 rounded border border-line-strong bg-surface px-3 py-1.5 font-mono text-xs hover:border-ink"
              >
                <Download size={12} /> {name}
              </button>
            ),
        )}
      </div>
    </div>
  );
}
