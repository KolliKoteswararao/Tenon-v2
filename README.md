# Tenon

Deterministic security for Model Context Protocol traffic: a static OWASP
scanner, a client proxy (`tenon proxy`), a server shield (`tenon shield`) and a
web app. No model sits in the security path. A policy check takes about 1.1 ms.
In front of a local stdio server, `tenon proxy` adds about 4 to 5 ms to an
allowed call, its signed SQLite receipt included (one Windows 11 laptop).

Read [THREAT_MODEL.md](THREAT_MODEL.md) before relying on any of it.

The proxy, the shield and `tenon lock` speak both kinds of MCP: the stateless
2026-07-28 revision and the earlier ones that start with `initialize`
(2025-06-18, 2025-11-25).

## Download

The `tenon` command, ready to run, with no Rust or C compiler to install. Take
the file for your system from the
[latest release](https://github.com/KolliKoteswararao/Tenon-v2/releases/latest):

| System | File |
|---|---|
| Windows x64 | `tenon-windows-x64.zip` |
| macOS, Apple silicon | `tenon-macos-arm64.tar.gz` |
| macOS, Intel | `tenon-macos-x64.tar.gz` |
| Linux x64, glibc 2.35 or later (Ubuntu 22.04, Debian 12) | `tenon-linux-x64.tar.gz` |
| Linux arm64, glibc 2.35 or later | `tenon-linux-arm64.tar.gz` |

On Windows, in PowerShell:

```powershell
curl.exe -LO https://github.com/KolliKoteswararao/Tenon-v2/releases/latest/download/tenon-windows-x64.zip
```

```powershell
Expand-Archive tenon-windows-x64.zip -DestinationPath tenon
```

```powershell
.\tenon\tenon.exe --version
```

On macOS or Linux, with your system's file name:

```sh
curl -LO https://github.com/KolliKoteswararao/Tenon-v2/releases/latest/download/tenon-linux-x64.tar.gz
tar -xzf tenon-linux-x64.tar.gz
./tenon --version
```

Then move `tenon` to a folder on your `PATH`. `SHA256SUMS` on the release page
lists each file's hash. The files are not code-signed, so Windows or macOS may
warn about one you downloaded in a browser.

The download is the command only. The web dashboard, where calls held in
`--mode enforce` are approved, runs from this repository, as below.

## Run it locally

You need Rust 1.89 or later (with a C toolchain) and Node 22.

```powershell
cargo install --locked --path crates/tenon-cli
```

```powershell
tenon scan .
```

The web app and its worker, in two terminals:

```powershell
cargo run --release -p tenon-worker
```

```powershell
npm --prefix apps/web ci
```

```powershell
npm --prefix apps/web run dev
```

Open <http://127.0.0.1:4311>. Use `127.0.0.1`, not `localhost`.

### Live telemetry and approvals

Put the proxy in front of a server, from the folder that holds this repository:

```powershell
tenon proxy --listen 127.0.0.1:8791 -- npx -y @modelcontextprotocol/server-filesystem .
```

`http://127.0.0.1:4311/dashboard` reads `.tenon/bridge.token` and connects. If
your proxy runs in another folder, set `TENON_BRIDGE_TOKEN_FILE` to its token
file, or paste the token into the page. Calls are held only with
`--mode enforce`, after `tenon lock`.

## Undo, lanes and blast radius

Every tool call is put in a lane, after the security checks and before it runs:

| Lane | What it is | What happens |
|---|---|---|
| `L0` | A read | Runs. Nothing to undo. |
| `L1` | A local file write, edit, move or delete | The files are snapshotted first, then it runs. Undoable. |
| `L2` | An external write with a `[[compensators]]` rule | The inverse call is recorded, then it runs. Undoable. |
| `L3` | Irreversible, or Tenon cannot tell | `HOLD` for a person. Not undoable. |

In a tainted session `L1` and `L2` become `L3`. A file write held for that
reason alone is still snapshotted once you approve it, so you can undo it. An
approved external write, and a call that was `L3` to begin with, cannot be
undone. Holds happen only in `--mode enforce`; the default `audit` mode takes the
snapshots and stops nothing.

**Enforce mode now holds more than before.** A write Tenon cannot name is `L3`
even in a clean session. Declare its lane under `[lanes]`, or set
`[undo] enabled = false` to turn lanes off.

```powershell
tenon history
```

```powershell
tenon undo --dry-run
```

```powershell
tenon undo
```

`tenon undo` takes `--last N` (default 1), `--receipt <id>` or `--session <id>`,
and `--force`. It undoes newest first. If a file is not what the agent left, it
changes nothing and exits 1. The local dashboard's **Undo & History** tab does the same,
one receipt at a time.

All of it lives in `tenon.toml`, and every setting is optional. These are the
defaults, followed by examples:

```toml
[undo]
enabled = true
max_snapshot_bytes = 5242880   # a larger file cannot be snapshotted
max_blob_bytes = 268435456     # all snapshots together, in .tenon/blobs
retention_days = 7
on_limit = "hold"              # or "refuse", when a snapshot cannot be taken

[blast_radius]                 # per session; the call that would exceed it is refused
enabled = true
max_files_modified = 50
max_deletes = 10
max_writes = 200
max_external_calls = 100

[lanes]                        # tool name = "L0" | "L1" | "L2" | "L3"
run_formatter = "L3"

[[compensators]]
tool = "create_issue"
server = "github"              # optional
inverse_tool = "update_issue"
capture = { number = "/number", repo = "args:/repo" }  # result, or the call's arguments
arg_template = { repo = "{repo}", issue_number = "{number}", state = "closed" }
```

The blast-radius limits are on by default. An inverse call needs a running proxy
connected to that server; without one, `tenon undo` prints the call for you to
make and exits 1.

## Deploy the public site

A hosted site scans repositories and shows the directory, badges and Trust
Center pages. It has no live proxy telemetry: that stays on the machine where
your agent runs.

### 1. The worker (Docker, Fly.io or Railway)

| Variable | Value |
|---|---|
| `TENON_OPERATOR_TOKEN` | A long random string. Reads results not confirmed public. |
| `TENON_WORKER_ALLOWED_HOSTS` | The worker's host name, such as `tenon-worker.fly.dev` |
| `TENON_WORKER_ORIGINS` | The web app's origin, such as `https://your-app.vercel.app` |
| `GITHUB_TOKEN` | Unset, or a public-only token with the flag below |
| `TENON_GITHUB_PUBLIC_ONLY` | `false` (default) or `true`, see below |
| `TENON_TRUST_PROXY` | `off` (default), `fly` or `xff`, see below |

The worker allows 60 `POST` requests a minute per connecting address. Behind a
proxy every visitor connects from the proxy's address and shares that allowance.
`TENON_TRUST_PROXY=fly` counts by `Fly-Client-IP`; `xff` counts by the rightmost
`X-Forwarded-For` hop that is not a private address (Railway, or your own TLS
proxy, which must append to that header). Set it only when nothing can reach the
worker except through that proxy, or callers choose their own address. With it
set, the worker treats itself as networked even on `127.0.0.1`.

With `GITHUB_TOKEN` set on a networked worker, only a request carrying the
operator token may scan, and the web app does not send it. Without it, scans
work for public repositories at GitHub's 60 requests an hour, shared by all
visitors.

**A token on a public site (5,000 requests an hour).** Create a fine-grained
personal access token with repository access set to *Public repositories
(read-only)* and no other permission, and set it together with
`TENON_GITHUB_PUBLIC_ONLY=true` (exactly `true`). The worker then starts on a
networked address without an operator token, and any visitor may scan. It asks
GitHub about each repository first, and one that is not public gets the same 404
as one that does not exist. Still create the token that narrow: the worker cannot
see what a token may read.

In this mode the token is sent only to GitHub's API, about three requests a scan,
and files are downloaded from `raw.githubusercontent.com` without it. So a scan
costs the same quota whatever its size. GitHub
[limits those unauthenticated downloads too](https://github.blog/changelog/2025-05-08-updated-rate-limits-for-unauthenticated-requests/),
by address and separately from the 5,000. Without the flag, a worker with a token
spends one API request on every file.

On Fly.io:

```powershell
fly secrets set TENON_GITHUB_PUBLIC_ONLY=true GITHUB_TOKEN=<public-read-only-token>
```

The image listens on `0.0.0.0:8788` and does not terminate TLS.

**Any Docker host** (put your TLS proxy in front):

```powershell
docker build -f deploy/Dockerfile.worker -t tenon-worker .
```

```powershell
docker run -d -p 127.0.0.1:8788:8788 -v tenon-worker:/var/lib/tenon -e TENON_OPERATOR_TOKEN -e TENON_WORKER_ALLOWED_HOSTS -e TENON_WORKER_ORIGINS tenon-worker
```

Or use the `worker` profile in
[deploy/docker-compose.example.yml](deploy/docker-compose.example.yml).

**Fly.io**, from the repository root:

```powershell
fly launch --no-deploy --dockerfile deploy/Dockerfile.worker --internal-port 8788
```

```powershell
fly secrets set TENON_OPERATOR_TOKEN=<random> TENON_WORKER_ALLOWED_HOSTS=<app>.fly.dev TENON_WORKER_ORIGINS=https://<your-app>.vercel.app TENON_TRUST_PROXY=fly
```

```powershell
fly deploy
```

**Railway:** create a service from the repository, set
`RAILWAY_DOCKERFILE_PATH=deploy/Dockerfile.worker` and the variables above (with
`TENON_TRUST_PROXY=xff`), and
generate a domain with target port 8788.

On Fly and Railway the worker's scan cache and signing key are lost at each
deploy unless you attach a volume at `/var/lib/tenon`. The image runs as user
10001, so that volume must be writable by it (on Railway, set
`RAILWAY_RUN_UID=0`). Keep any health check TCP: an HTTP check with another
`Host` header is refused.

### 2. The web app (Vercel)

Import the repository with **Root Directory** `apps/web`, then set:

| Variable | Value |
|---|---|
| `NEXT_PUBLIC_TENON_MODE` | `hosted` |
| `TENON_WORKER_URL` | `https://<your worker host>` |
| `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Optional |

The build fails if `TENON_WORKER_URL` is missing, so a site can never fall back
to a visitor's own `127.0.0.1`. Both are read at build time: redeploy after
changing them.

### 3. Supabase (optional)

Apply `supabase/migrations/0001_init.sql` and enable the GitHub provider with
your site's URL as a redirect. Nothing in v1 writes organizations or scans.

## Run the server shield

See [deploy/docker-compose.example.yml](deploy/docker-compose.example.yml) and
[deploy/shield.example.toml](deploy/shield.example.toml). `deploy/shield.toml`
is ignored by git.

## Verify

```powershell
cargo test --workspace
```

```powershell
npm --prefix apps/web test
```

## License

[Apache License 2.0](LICENSE).
