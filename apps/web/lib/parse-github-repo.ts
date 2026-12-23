// A port of `parse_github_repo` in crates/tenon-worker/src/repo.rs. The two must
// accept and refuse the same input; both test files carry the same cases.

export interface RepoRef {
  owner: string;
  repo: string;
  ref: string | null;
  subpath: string | null;
}

export type ParseResult = { ok: true; value: RepoRef } | { ok: false; error: string };

const EMPTY = "Enter a GitHub repository as owner/repo or https://github.com/owner/repo";

const invalid = (what: string): ParseResult => ({
  ok: false,
  error: `Not a valid GitHub repository address: ${what}`,
});

const validOwner = (owner: string) => /^(?!-)[A-Za-z0-9-]{1,39}$/.test(owner);
const validName = (name: string) =>
  /^[A-Za-z0-9._-]{1,100}$/.test(name) && name !== "." && name !== "..";
const validRef = (ref: string) => /^[A-Za-z0-9._+@-]{1,200}$/.test(ref) && !ref.includes("..");

export function parseGitHubRepo(input: string): ParseResult {
  let text = input.trim();
  if (!text) return { ok: false, error: EMPTY };
  if (text.length > 500 || /\s/.test(text)) return invalid("spaces or an oversized address");
  text = text.split(/[?#]/)[0] ?? text;

  let urlForm = false;
  if (text.startsWith("git@github.com:")) {
    text = text.slice("git@github.com:".length);
  } else if (text.includes("://")) {
    const at = text.indexOf("://");
    const scheme = text.slice(0, at).toLowerCase();
    if (scheme !== "https" && scheme !== "http") return invalid("only http and https URLs");
    urlForm = true;
    text = text.slice(at + 3);
  }
  const parts = text.replace(/\/+$/, "").split("/");
  const first = parts[0] ?? "";
  if (first.includes("@") && first.length > 1 && !first.startsWith("@")) {
    return {
      ok: false,
      error: "Remove the credential from the URL; the worker reads GITHUB_TOKEN itself",
    };
  }
  const host = first.toLowerCase();
  if (host === "github.com" || host === "www.github.com") {
    parts.shift();
  } else if (urlForm || (host.includes(".") && parts.length > 1)) {
    return { ok: false, error: "Only github.com repositories can be scanned" };
  }

  const [rawOwner, rawName, ...rest] = parts;
  if (rawOwner === undefined) return { ok: false, error: EMPTY };
  const owner = rawOwner.replace(/^@+/, "");
  if (!validOwner(owner)) return invalid("the owner name");
  if (rawName === undefined) {
    return {
      ok: false,
      error: `\`${owner}\` is a GitHub profile, not a repository. Use owner/repo, for example ${owner}/project`,
    };
  }
  const repo = rawName.replace(/\.git$/, "");
  if (!validName(repo)) return invalid("the repository name");

  if (rest.length === 0) return { ok: true, value: { owner, repo, ref: null, subpath: null } };
  const [kind, ref, ...path] = rest;
  if ((kind !== "tree" && kind !== "blob") || ref === undefined) {
    return invalid("only /tree/<ref> or /blob/<ref> may follow the repository");
  }
  if (!validRef(ref) || path.some((p) => p === ".." || p === "")) {
    return invalid("the branch, tag or path");
  }
  return { ok: true, value: { owner, repo, ref, subpath: path.length ? path.join("/") : null } };
}

/** The dossier address of a parsed repository. */
export function scanPath({ owner, repo, ref }: RepoRef): string {
  const query = ref ? `?ref=${encodeURIComponent(ref)}` : "";
  return `/scan/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}${query}`;
}
