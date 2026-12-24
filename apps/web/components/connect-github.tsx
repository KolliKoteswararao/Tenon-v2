"use client";

import { Command } from "cmdk";
import { FolderGit2, Lock, X } from "lucide-react";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { HOSTED } from "@/lib/config";
import { publicOnly } from "@/lib/connect-copy";
import { parseCredential, type Credential } from "@/lib/credential";
import { BadCredentialError, connect } from "@/lib/github";
import { parseGitHubRepo, scanPath } from "@/lib/parse-github-repo";
import { supabase } from "@/lib/supabase";
import { useApp } from "./providers";
import { useWorkerHealth } from "./use-worker-health";

const STORE = "tenon-github";
/** The last token Supabase handed over, so that a replay of it is ignored. */
const SEEN_OAUTH = "tenon-github-oauth";

const field =
  "min-w-0 flex-1 rounded border border-line-strong bg-paper px-3 py-2 font-mono text-sm outline-none focus:border-ink";
const submit = "rounded bg-ink px-3 py-2 text-sm text-paper disabled:opacity-50";

export function ConnectGitHub({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { connection, setConnection } = useApp();
  const router = useRouter();
  const dialog = useRef<HTMLDialogElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [token, setToken] = useState("");
  const [username, setUsername] = useState("");
  const client = supabase();
  const hasPrivate = connection?.repos.some((r) => r.private) ?? false;
  const { health } = useWorkerHealth(open && hasPrivate);
  /** Only the newest attempt may change anything. */
  const attempt = useRef(0);

  useEffect(() => {
    const element = dialog.current;
    if (open && !element?.open) element?.showModal();
    if (!open && element?.open) element.close();
  }, [open]);

  const load = useCallback(
    async (credential: Credential, announce: boolean) => {
      const mine = ++attempt.current;
      setBusy(true);
      setError(null);
      try {
        const next = await connect(credential);
        if (mine !== attempt.current) return;
        setConnection(next);
        sessionStorage.setItem(STORE, JSON.stringify(credential));
        if (announce) toast.success(`Connected as ${next.account.login}`);
      } catch (cause) {
        if (mine !== attempt.current) return;
        const message = cause instanceof Error ? cause.message : String(cause);
        if (cause instanceof BadCredentialError) sessionStorage.removeItem(STORE);
        setError(message);
        // The dialog may be closed, as after an OAuth redirect.
        toast.error(message);
      } finally {
        if (mine === attempt.current) setBusy(false);
      }
    },
    [setConnection],
  );

  // Restore this tab's connection, and pick up the token Supabase OAuth returns.
  // A new sign-in wins over a stored credential, which may have expired. The
  // same token again (Supabase replays it on reload) does not.
  useEffect(() => {
    const stored = parseCredential(sessionStorage.getItem(STORE));
    if (stored) void load(stored, false);
    else sessionStorage.removeItem(STORE);
    const subscription = client?.auth.onAuthStateChange((_event, session) => {
      const provider = session?.provider_token;
      // Supabase asks not to await inside this callback.
      if (!provider) return;
      const replay = sessionStorage.getItem(SEEN_OAUTH) === provider;
      if (replay && sessionStorage.getItem(STORE)) return;
      sessionStorage.setItem(SEEN_OAUTH, provider);
      setTimeout(() => void load({ token: provider }, true), 0);
    });
    return () => subscription?.data.subscription.unsubscribe();
  }, [client, load]);

  const disconnect = async () => {
    sessionStorage.removeItem(STORE);
    sessionStorage.removeItem(SEEN_OAUTH);
    setConnection(null);
    setToken("");
    await client?.auth.signOut();
    toast("Disconnected from GitHub");
  };

  const signIn = async () => {
    const result = await client?.auth.signInWithOAuth({
      provider: "github",
      options: { redirectTo: location.origin, scopes: "read:user" },
    });
    if (result?.error) setError(result.error.message);
  };

  const scan = (fullName: string) => {
    const parsed = parseGitHubRepo(fullName);
    if (!parsed.ok) {
      setError(parsed.error);
      return;
    }
    onClose();
    router.push(scanPath(parsed.value));
  };

  return (
    <dialog
      ref={dialog}
      onClose={onClose}
      onClick={(event) => event.target === dialog.current && onClose()}
      aria-labelledby="connect-title"
      data-lenis-prevent
      className="m-auto w-[min(34rem,calc(100vw-2rem))] rounded-md border border-line-strong bg-surface p-0 text-ink"
    >
      <div className="flex items-center justify-between border-b border-line px-4 py-3">
        <h2 id="connect-title" className="text-sm font-medium">
          {connection ? "Choose a repository to scan" : "List my repos"}
        </h2>
        <button type="button" onClick={onClose} aria-label="Close" className="text-muted">
          <X size={16} />
        </button>
      </div>

      {error && (
        <p role="alert" className="border-b border-line px-4 py-2.5 text-sm text-block-text">
          {error}
        </p>
      )}

      {connection ? (
        <>
          <Command label="Repositories">
            <Command.Input
              placeholder={`Search ${connection.repos.length} repositories`}
              className="w-full border-b border-line bg-transparent px-4 py-3 text-sm outline-none placeholder:text-muted"
            />
            <Command.List className="h-72 overflow-y-auto p-1.5">
              <Command.Empty className="px-3 py-6 text-sm text-muted">
                No repository matches.
              </Command.Empty>
              {connection.repos.map((repo) => (
                <Command.Item
                  key={repo.full_name}
                  value={repo.full_name}
                  onSelect={() => scan(repo.full_name)}
                >
                  <span className="min-w-0 truncate font-mono text-xs">{repo.full_name}</span>
                  <span className="flex shrink-0 items-center gap-1 text-xs text-muted">
                    {repo.private && (
                      <>
                        <Lock size={11} /> private
                      </>
                    )}
                    {!repo.private && "public"}
                  </span>
                </Command.Item>
              ))}
            </Command.List>
          </Command>
          <div className="space-y-2 border-t border-line px-4 py-3 text-xs text-muted">
            {connection.truncated && <p>Showing the 500 most recently pushed repositories.</p>}
            {hasPrivate && (
              <p>
                {publicOnly(health, HOSTED) ? (
                  "Private repositories are listed but not scanned here."
                ) : (
                  <>
                    Scanning a private repository needs <code>GITHUB_TOKEN</code> set where
                    tenon-worker runs.
                  </>
                )}{" "}
                Your browser token is never sent to the worker.
              </p>
            )}
            <button type="button" onClick={disconnect} className="text-ink underline">
              Disconnect {connection.account.login}
            </button>
          </div>
        </>
      ) : (
        <div className="space-y-5 p-4">
          {HOSTED && (
            <p className="text-sm">
              Public repositories only. For private code, run <code>tenon scan .</code> on your
              machine.
            </p>
          )}
          {client && (
            <button
              type="button"
              onClick={signIn}
              className={`${submit} flex w-full items-center justify-center gap-2`}
            >
              <FolderGit2 size={15} /> Sign in with GitHub (public repositories)
            </button>
          )}
          {client && (
            <p className="-mt-3 text-xs text-muted">
              Sign-in asks only to read your profile (<code>read:user</code>), so it lists public
              repositories.{!HOSTED && " To list private ones, use a token below."}
            </p>
          )}
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (username.trim()) void load({ username: username.trim() }, true);
            }}
          >
            <label htmlFor="gh-user" className="text-sm">
              GitHub username, for public repositories
            </label>
            <div className="mt-1.5 flex gap-2">
              <input
                id="gh-user"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                placeholder="octocat"
                className={field}
              />
              <button type="submit" disabled={busy || !username.trim()} className={submit}>
                List repositories
              </button>
            </div>
          </form>
          {!HOSTED && (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                if (token.trim()) void load({ token: token.trim() }, true);
              }}
            >
              <label htmlFor="gh-token" className="text-sm">
                Or a personal access token, to include private ones
              </label>
              <div className="mt-1.5 flex gap-2">
                <input
                  id="gh-token"
                  type="password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  autoComplete="off"
                  placeholder="github_pat_…"
                  className={field}
                />
                <button type="submit" disabled={busy || !token.trim()} className={submit}>
                  Connect
                </button>
              </div>
              <p className="mt-2 text-xs text-muted">
                The token goes only to api.github.com and is forgotten when you close this tab. A
                fine-grained token with read-only repository metadata is enough.
              </p>
            </form>
          )}
          {busy && <p className="text-sm text-muted">Asking GitHub…</p>}
          {!client && !HOSTED && (
            <p className="border-t border-line pt-3 text-xs text-muted">
              One-click GitHub sign-in turns on once the Supabase variables in{" "}
              <code>apps/web/.env.example</code> are set.
            </p>
          )}
        </div>
      )}
    </dialog>
  );
}
