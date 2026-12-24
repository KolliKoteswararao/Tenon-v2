# Tenon

Deterministic security for Model Context Protocol traffic: a static OWASP
scanner, a client proxy (`tenon proxy`), a server shield (`tenon shield`) and a
web app. No model sits in the security path. A policy check takes about 1.1 ms;
an allowed call with its signed SQLite receipt about 2.6 ms end to end.

Read [THREAT_MODEL.md](THREAT_MODEL.md) before relying on any of it.

The proxy, the shield and `tenon lock` speak both kinds of MCP: the stateless
2026-07-28 revision and the earlier ones that start with `initialize`
(2025-06-18, 2025-11-25).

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
| `GITHUB_TOKEN` | Leave unset for a public site, see below |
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
