"use client";

import { Lock } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { HOSTED } from "@/lib/config";
import { privateNote, publicOnly, workerStatus } from "@/lib/connect-copy";
import { badgeMarkdown, workflowYaml } from "@/lib/generators";
import { REPO_GIT } from "@/lib/nav";
import { parseGitHubRepo, scanPath } from "@/lib/parse-github-repo";
import { Snippet } from "../code";
import { useApp } from "../providers";
import { useWorkerHealth } from "../use-worker-health";
import { Field, input } from "./field";

const PAGE = 8;

export function GitHubConnector({
  source,
  onSource,
}: {
  source: string;
  onSource: (value: string) => void;
}) {
  const { connection, openConnect } = useApp();
  const router = useRouter();
  const { health, error } = useWorkerHealth();
  const status = health ? workerStatus(health, HOSTED) : error;
  const note = privateNote(publicOnly(health, HOSTED));
  const [query, setQuery] = useState("");
  const [shown, setShown] = useState(PAGE);
  const [address, setAddress] = useState("");
  const parsed = parseGitHubRepo(address || connection?.repos[0]?.full_name || "");
  const [origin, setOrigin] = useState("");
  useEffect(() => setOrigin(location.origin), []);

  const matching = (connection?.repos ?? []).filter((r) =>
    r.full_name.toLowerCase().includes(query.trim().toLowerCase()),
  );
  const scan = (fullName: string) => {
    const repo = parseGitHubRepo(fullName);
    if (repo.ok) router.push(scanPath(repo.value));
  };

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <div className="min-w-0">
        <h2 className="font-serif text-2xl">Your repositories</h2>
        {status && <p className="mt-1 text-sm break-words text-muted">{status}</p>}
        {!connection ? (
          <div className="mt-3 rounded-md border border-line bg-surface p-4">
            <p className="text-sm">
              {HOSTED
                ? "Enter a GitHub username to list its public repositories."
                : "Connect with a username, a personal access token or GitHub sign-in to list what you can scan."}
            </p>
            <button
              type="button"
              onClick={openConnect}
              className="mt-3 rounded bg-ink px-4 py-2 text-sm text-paper"
            >
              List my repos
            </button>
          </div>
        ) : (
          <div className="mt-3 overflow-hidden rounded-md border border-line bg-surface">
            <input
              aria-label="Search repositories"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setShown(PAGE);
              }}
              placeholder={`Search ${connection.repos.length} repositories of ${connection.account.login}`}
              className="w-full border-b border-line bg-transparent px-4 py-3 text-sm outline-none placeholder:text-muted focus:bg-paper"
            />
            <ul className="divide-y divide-line">
              {matching.slice(0, shown).map((repo) => (
                <li key={repo.full_name} className="flex min-w-0 items-start gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <p className="font-mono text-sm break-all">{repo.full_name}</p>
                    {repo.description && (
                      <p className="truncate text-xs text-muted">{repo.description}</p>
                    )}
                    {repo.private && (
                      <p className="mt-1 flex items-start gap-1.5 text-xs text-tainted">
                        <Lock size={12} className="mt-0.5 shrink-0" />
                        {note}
                      </p>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => scan(repo.full_name)}
                    className="shrink-0 rounded border border-line-strong px-3 py-1.5 text-sm hover:border-ink"
                  >
                    Scan
                  </button>
                </li>
              ))}
            </ul>
            {matching.length === 0 && <p className="px-4 py-3 text-sm">No repository matches.</p>}
            {matching.length > shown && (
              <button
                type="button"
                onClick={() => setShown((n) => n + PAGE * 3)}
                className="w-full border-t border-line px-4 py-2.5 text-sm hover:bg-sunken"
              >
                Show more ({matching.length - shown} left)
              </button>
            )}
            {connection.truncated && (
              <p className="border-t border-line px-4 py-2 text-xs text-muted">
                Only the 500 most recently pushed repositories are listed.
              </p>
            )}
          </div>
        )}
      </div>

      <div className="min-w-0 space-y-3">
        <h2 className="font-serif text-2xl">Scan every push</h2>
        <Field
          label="Tenon source (change only if you forked it)"
          hint="CI builds the tenon command from it."
        >
          <input
            value={source}
            onChange={(e) => onSource(e.target.value)}
            placeholder={REPO_GIT}
            spellCheck={false}
            className={input}
          />
        </Field>
        <Snippet
          title=".github/workflows/tenon.yml"
          filename="tenon.yml"
          code={workflowYaml(source)}
          lang="yaml"
        />
        <Field label="Repository for the README badge">
          <input
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder={connection?.repos[0]?.full_name ?? "owner/repo"}
            spellCheck={false}
            className={input}
          />
        </Field>
        {parsed.ok && origin ? (
          <>
            <Snippet
              title="README.md"
              code={badgeMarkdown(origin, parsed.value.owner, parsed.value.repo)}
              lang="text"
            />
            <p className="text-xs text-muted">
              The badge shows the last scan this worker ran. A 127.0.0.1 address renders only on
              your machine.
            </p>
          </>
        ) : (
          <p className="text-sm text-muted">
            {address && !parsed.ok ? parsed.error : "Enter a repository to get its badge."}
          </p>
        )}
      </div>
    </div>
  );
}
