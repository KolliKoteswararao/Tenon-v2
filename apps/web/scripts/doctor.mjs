// `npm run doctor`: is this machine ready to run Tenon's web app?
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const WORKER = "http://127.0.0.1:8788";
const PROXY = "http://127.0.0.1:8789";

/** `KEY=value` lines; comments and blanks ignored, matching quotes removed. */
export function parseEnv(text) {
  const values = {};
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (match) values[match[1]] = match[2].replace(/^(["'])(.*)\1$/, "$2");
  }
  return values;
}

/**
 * The verdicts, from what was found. `env` is `.env.local` (null when absent),
 * `worker` and `proxy` are their `/health` bodies or null.
 */
export function diagnose({ env, worker, proxy, shellToken }) {
  const checks = [];
  const add = (level, name, detail, fix) => checks.push({ level, name, detail, fix });

  const address = env?.NEXT_PUBLIC_TENON_WORKER_URL || env?.TENON_WORKER_URL || "";
  if (env === null) {
    add("warn", ".env.local", "not found; defaults are in use", "copy .env.example to .env.local to change them");
  } else if (/\/\/localhost[:/]?/.test(address)) {
    add("fail", ".env.local", "the worker URL uses localhost", `use ${WORKER}: Node on Windows may resolve localhost to ::1`);
  } else if (Boolean(env.NEXT_PUBLIC_SUPABASE_URL) !== Boolean(env.NEXT_PUBLIC_SUPABASE_ANON_KEY)) {
    add("fail", ".env.local", "only one of the two Supabase values is set", "set both, or neither");
  } else {
    add("ok", ".env.local", env.NEXT_PUBLIC_SUPABASE_URL ? "found, Supabase configured" : "found, Supabase off");
  }

  if (worker?.service === "tenon-worker") {
    add("ok", "worker", `${WORKER} answered, version ${worker.version}`);
  } else {
    add("fail", "worker", `nothing healthy on ${WORKER}`, "cargo run --release -p tenon-worker");
  }

  if (proxy?.service === "tenon-proxy") {
    add("ok", "proxy", `${PROXY} answered, ${proxy.pending_holds} held call(s)`);
  } else {
    add("warn", "proxy", `no tenon proxy on ${PROXY}; the dashboard will show it offline`, "tenon proxy --listen 127.0.0.1:8791 -- <your MCP server command>");
  }

  if (worker?.github_token) {
    add("ok", "GITHUB_TOKEN", "the worker has one");
  } else if (env?.GITHUB_TOKEN || shellToken) {
    add("warn", "GITHUB_TOKEN", "set here, but the running worker does not have it", "set it in the shell that starts the worker (it does not read .env.local), then restart the worker");
  } else {
    add("warn", "GITHUB_TOKEN", "not set: 60 GitHub requests an hour, public repositories only", "set GITHUB_TOKEN in the shell that starts the worker");
  }
  return checks;
}

async function health(base) {
  try {
    const response = await fetch(`${base}/health`, { signal: AbortSignal.timeout(2000) });
    return response.ok ? await response.json() : null;
  } catch {
    return null;
  }
}

async function main() {
  const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  const env = await readFile(path.join(web, ".env.local"), "utf8").then(parseEnv, () => null);
  const [worker, proxy] = await Promise.all([health(WORKER), health(PROXY)]);
  const checks = diagnose({ env, worker, proxy, shellToken: Boolean(process.env.GITHUB_TOKEN) });
  for (const { level, name, detail, fix } of checks) {
    console.log(`${level.padEnd(4)}  ${name.padEnd(13)} ${detail}`);
    if (fix) console.log(`      ${" ".repeat(13)} -> ${fix}`);
  }
  const failed = checks.filter((c) => c.level === "fail").length;
  const warned = checks.filter((c) => c.level === "warn").length;
  console.log(`\n${failed ? `${failed} problem(s) to fix` : "ready"}${warned ? `, ${warned} warning(s)` : ""}`);
  process.exitCode = failed ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
