"use client";

import { motion } from "motion/react";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { FIXTURE_OWNER, FIXTURES } from "@/lib/config";
import { parseGitHubRepo, scanPath } from "@/lib/parse-github-repo";
import { ConfigInput, ConfigResults, useConfigAudit } from "./config-analyzer";
import { useApp, type HeroTab } from "./providers";

const TABS: { id: HeroTab; label: string }[] = [
  { id: "repo", label: "Scan GitHub Repo" },
  { id: "config", label: "Paste .mcp.json" },
];

function RepoInput() {
  const router = useRouter();
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    const parsed = parseGitHubRepo(value);
    if (!parsed.ok) {
      setError(parsed.error);
      return;
    }
    router.push(scanPath(parsed.value));
  };

  return (
    <form onSubmit={submit} noValidate>
      <label htmlFor="repo" className="sr-only">
        GitHub repository
      </label>
      <div className="flex flex-col gap-2 sm:flex-row">
        <input
          id="repo"
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            setError(null);
          }}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={error !== null}
          aria-describedby={error ? "repo-error" : undefined}
          placeholder="owner/repo or a github.com URL"
          className="min-w-0 flex-1 rounded border border-line-strong bg-paper px-3 py-2.5 font-mono text-sm outline-none focus:border-ink"
        />
        <button type="submit" className="rounded bg-ink px-5 py-2.5 text-sm text-paper">
          Scan repository
        </button>
      </div>
      {error && (
        <p id="repo-error" role="alert" className="mt-2 text-sm text-block-text">
          {error}
        </p>
      )}
      <p className="mt-3 text-xs text-muted">Or try a bundled sample:</p>
      <div className="mt-1.5 flex flex-wrap gap-2">
        {FIXTURES.map((name) => (
          <button
            key={name}
            type="button"
            onClick={() => router.push(`/scan/${FIXTURE_OWNER}/${name}`)}
            className="rounded border border-line px-2 py-1 font-mono text-xs hover:border-ink"
          >
            {name}
          </button>
        ))}
      </div>
    </form>
  );
}

export function Hero() {
  const { heroTab, setHeroTab } = useApp();
  const config = useConfigAudit();

  return (
    <section
      id="scan"
      className="dot-grid relative isolate border-b border-line"
      onPointerMove={(event) => {
        const box = event.currentTarget.getBoundingClientRect();
        event.currentTarget.style.setProperty("--mx", `${event.clientX - box.left}px`);
        event.currentTarget.style.setProperty("--my", `${event.clientY - box.top}px`);
      }}
    >
      <div className="mx-auto max-w-7xl px-4 py-12 sm:px-6 sm:py-16">
        <div className="grid items-start gap-8 lg:grid-cols-[1.05fr_1fr] lg:gap-12">
          <div className="min-w-0">
            <h1 className="font-serif text-[2.75rem] leading-[1.02] tracking-tight text-balance sm:text-6xl xl:text-7xl">
              The two-sided trust layer between AI agents and everything they touch.
            </h1>
            <p className="mt-5 max-w-xl text-base text-muted">
              Scan an MCP server before you install it. Put a proxy beside your agent and a shield in
              front of your server, and every tool call is signed, checked and recorded.
            </p>
          </div>

          <div className="min-w-0 rounded-md border border-line-strong bg-surface">
            <div role="tablist" aria-label="What to check" className="flex border-b border-line">
              {TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  id={`tab-${tab.id}`}
                  aria-selected={heroTab === tab.id}
                  aria-controls="hero-panel"
                  onClick={() => setHeroTab(tab.id)}
                  className={`relative flex-1 px-3 py-3 text-sm ${heroTab === tab.id ? "text-ink" : "text-muted hover:text-ink"}`}
                >
                  {tab.label}
                  {heroTab === tab.id && (
                    <motion.span
                      layoutId="hero-tab"
                      transition={{ type: "spring", stiffness: 420, damping: 34, mass: 0.8 }}
                      className="absolute inset-x-0 -bottom-px h-0.5 bg-ink"
                    />
                  )}
                </button>
              ))}
            </div>
            <div id="hero-panel" role="tabpanel" aria-labelledby={`tab-${heroTab}`} className="p-4">
              {heroTab === "repo" ? <RepoInput /> : <ConfigInput state={config} />}
            </div>
          </div>
        </div>

        {heroTab === "config" && config.audit && (
          <div className="mt-8">
            <ConfigResults audit={config.audit} />
          </div>
        )}
      </div>
    </section>
  );
}
