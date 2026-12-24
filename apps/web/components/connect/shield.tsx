"use client";

import { useState } from "react";
import {
  clientOnlyPolicy,
  composeYaml,
  setupScript,
  shieldToml,
  shieldWarnings,
  SHIELD_DEFAULTS,
  type Dialect,
  type Mode,
  type ShieldForm,
} from "@/lib/generators";
import { REPO_GIT } from "@/lib/nav";
import { Snippet } from "../code";
import { Field, input } from "./field";

export function ShieldConnector({
  source,
  onSource,
}: {
  source: string;
  onSource: (value: string) => void;
}) {
  const [form, setForm] = useState<ShieldForm>(SHIELD_DEFAULTS);
  const [handshake, setHandshake] = useState(true);
  const set = <K extends keyof ShieldForm>(key: K, value: ShieldForm[K]) =>
    setForm((previous) => ({ ...previous, [key]: value }));
  const minutes = (value: string) => Math.max(1, Math.floor(Number(value)) || 1);
  const warnings = shieldWarnings(form);

  return (
    <div className="grid gap-6 lg:grid-cols-[22rem_minmax(0,1fr)]">
      <form className="min-w-0 space-y-4" onSubmit={(event) => event.preventDefault()}>
        <h2 className="font-serif text-2xl">Shield an MCP server</h2>
        <label className="flex items-start gap-3 rounded-md border border-line bg-surface p-3">
          <input
            type="checkbox"
            checked={handshake}
            onChange={(e) => setHandshake(e.target.checked)}
            className="mt-1 size-4 accent-ink"
          />
          <span className="min-w-0">
            <span className="block text-sm">Require mutual handshake</span>
            <span className="block text-xs text-muted">
              Client and shield prove their keys before any call. The shield cannot run without it;
              turning it off gives you a proxy-only setup.
            </span>
          </span>
        </label>
        <Field label="Enforcement mode" hint="Audit records violations. Enforce blocks them.">
          <select
            value={form.mode}
            onChange={(e) => set("mode", e.target.value as Mode)}
            className={input}
          >
            <option value="enforce">enforce</option>
            <option value="audit">audit</option>
          </select>
        </Field>
        {handshake && (
          <>
            <Field label="Upstream MCP URL">
              <input
                value={form.upstream}
                onChange={(e) => set("upstream", e.target.value)}
                spellCheck={false}
                className={input}
              />
            </Field>
            <Field label="SQL dialect" hint="Queries are parsed and must be read-only.">
              <select
                value={form.dialect}
                onChange={(e) => set("dialect", e.target.value as Dialect)}
                className={input}
              >
                <option value="postgres">postgres</option>
                <option value="mysql">mysql</option>
                <option value="sqlite">sqlite</option>
              </select>
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Session idle TTL (min)">
                <input
                  type="number"
                  min={1}
                  value={form.idleMinutes}
                  onChange={(e) => set("idleMinutes", minutes(e.target.value))}
                  className={input}
                />
              </Field>
              <Field label="Session max TTL (min)">
                <input
                  type="number"
                  min={1}
                  value={form.lifetimeMinutes}
                  onChange={(e) => set("lifetimeMinutes", minutes(e.target.value))}
                  className={input}
                />
              </Field>
            </div>
            <Field label="Client id">
              <input
                value={form.clientId}
                onChange={(e) => set("clientId", e.target.value.trim())}
                spellCheck={false}
                className={input}
              />
            </Field>
            <Field label="Client public key" hint="From tenon keygen. Never paste a secret key.">
              <input
                value={form.clientKey}
                onChange={(e) => set("clientKey", e.target.value.trim())}
                spellCheck={false}
                autoComplete="off"
                className={input}
              />
            </Field>
            <Field
              label="Tenon source (change only if you forked it)"
              hint="Docker builds the shield from it."
            >
              <input
                value={source}
                onChange={(e) => onSource(e.target.value)}
                placeholder={REPO_GIT}
                spellCheck={false}
                className={input}
              />
            </Field>
          </>
        )}
      </form>

      <div className="min-w-0 space-y-4">
        {handshake ? (
          <>
            {warnings.map((warning) => (
              <p key={warning} className="text-sm break-words text-tainted">
                {warning}
              </p>
            ))}
            <Snippet title="shield.toml" filename="shield.toml" code={shieldToml(form)} lang="toml" />
            <Snippet
              title="setup.sh"
              filename="setup.sh"
              code={setupScript(form)}
              lang="bash"
            />
            <Snippet
              title="docker-compose.yml"
              filename="docker-compose.yml"
              code={composeYaml(source)}
              lang="yaml"
            />
          </>
        ) : (
          <>
            <p className="max-w-prose text-sm text-tainted">
              Without the handshake there is no shield: anything that can reach your server can call
              it. This protects only the clients you wrap.
            </p>
            <Snippet
              title="tenon.toml"
              filename="tenon.toml"
              code={clientOnlyPolicy(form.mode)}
              lang="toml"
            />
            <Snippet title="Terminal" code={"tenon wrap --config .mcp.json\ntenon lock"} lang="bash" />
          </>
        )}
      </div>
    </div>
  );
}
