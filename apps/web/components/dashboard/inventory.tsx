"use client";

import { useState } from "react";
import { HOSTED } from "@/lib/config";
import { inventory, type ServerEntry } from "@/lib/inventory";
import { input } from "../connect/field";

interface Machine {
  servers: ServerEntry[];
  read: string[];
  unreadable: string[];
}

export function Inventory({ seen }: { seen: string[] }) {
  const [machine, setMachine] = useState<Machine | null>(null);
  const [pasted, setPasted] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [reading, setReading] = useState(false);

  const read = async () => {
    setReading(true);
    setError(null);
    try {
      const response = await fetch("/api/inventory", { method: "POST" });
      const body = (await response.json()) as Machine & { error?: string };
      if (!response.ok) setError(body.error ?? `The web app answered ${response.status}`);
      else setMachine(body);
    } catch {
      setError("Could not reach the web app's own server.");
    }
    setReading(false);
  };

  let fromPaste: ServerEntry[] = [];
  let pasteError: string | null = null;
  if (pasted.trim()) {
    try {
      fromPaste = inventory(JSON.parse(pasted), "pasted");
      if (!fromPaste.length) pasteError = "No mcpServers or servers entries found.";
    } catch {
      pasteError = "That is not valid JSON.";
    }
  }
  const servers = [...(machine?.servers ?? []), ...fromPaste];
  const shadow = servers.filter((s) => !s.wrapped);

  return (
    <div className="space-y-5">
      <p className="max-w-prose text-sm text-muted">
        A shadow server is one your agent talks to directly, with no Tenon proxy in between. Only
        names and program or host names are shown; arguments, environment values and headers never
        leave the file.
      </p>
      <div className="flex flex-wrap items-center gap-3" hidden={HOSTED}>
        <button
          type="button"
          onClick={read}
          disabled={reading}
          className="rounded bg-ink px-3 py-1.5 text-sm text-paper disabled:opacity-50"
        >
          Read this machine’s client configs
        </button>
        {machine && (
          <p className="text-xs text-muted">
            {machine.read.length ? `Read ${machine.read.join(", ")}.` : "No config files found."}
            {machine.unreadable.length > 0 && ` Could not parse ${machine.unreadable.join(", ")}.`}
          </p>
        )}
      </div>
      {error && <p className="text-sm text-block-text">{error}</p>}
      <label className="block min-w-0">
        <span className="text-sm">
          {HOSTED ? "Paste" : "Or paste"} any .mcp.json (it stays in this browser)
        </span>
        <textarea
          value={pasted}
          onChange={(event) => setPasted(event.target.value)}
          rows={4}
          spellCheck={false}
          placeholder='{ "mcpServers": { ... } }'
          className={`${input} mt-1.5`}
          data-lenis-prevent
        />
        {pasteError && <span className="mt-1 block text-xs text-block-text">{pasteError}</span>}
      </label>

      {servers.length > 0 && (
        <>
          <p className="text-sm">
            <span className="font-mono">{shadow.length}</span> of{" "}
            <span className="font-mono">{servers.length}</span> configured servers bypass Tenon.
            {shadow.length > 0 && (
              <>
                {" "}
                Run <code className="font-mono">tenon wrap</code> in the project that configures
                them.
              </>
            )}
          </p>
          <ul className="divide-y divide-line rounded-md border border-line bg-surface">
            {servers.map((s) => (
              <li
                key={`${s.source}:${s.name}:${s.target}:${s.wrapped}`}
                className="grid min-w-0 gap-x-4 gap-y-1 px-4 py-2.5 sm:grid-cols-[6rem_minmax(0,1fr)_minmax(0,1fr)]"
              >
                <span
                  className={`w-fit self-start rounded-sm border px-1.5 font-mono text-xs ${
                    s.wrapped ? "border-clean text-clean" : "border-tainted text-tainted"
                  }`}
                >
                  {s.wrapped ? "WRAPPED" : "SHADOW"}
                </span>
                <span className="min-w-0 text-sm break-words">
                  {s.name}
                  <span className="ml-2 font-mono text-xs break-all text-muted">
                    {s.transport} {s.target}
                  </span>
                </span>
                <span className="min-w-0 text-xs break-words text-muted sm:text-right">
                  {s.source}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}

      <div>
        <h3 className="text-sm font-medium">Seen live on the bridge</h3>
        <p className="mt-1 font-mono text-xs break-words text-muted">
          {seen.length ? seen.join(", ") : "No server has sent an event in this page session."}
        </p>
      </div>
    </div>
  );
}
