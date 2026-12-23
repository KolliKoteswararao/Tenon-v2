# MASTER BLUEPRINT: TENON — DUAL-SIDED TRUST LAYER FOR MCP & AI AGENTS

Build **Tenon** from scratch as a clean, production-grade monorepo combining:
1. **Static OWASP & Anthropic Security Scanner** (`tenon-scanner`) with high-precision lexical filtering and auto-policy generation.
2. **V1 Client-Side Edge Proxy** (`tenon-proxy`) wrapping Claude Code, Cursor, and custom agents (`stdio` + Streamable HTTP) with a live local WebSocket event bridge to the UI.
3. **V3 Server-Side Reverse Proxy Shield** (`tenon-shield`) enforcing mutual 3-Way Handshake attestation ("Agent-TCP"), SQL AST read-only verification, and zero-bypass guarantees.
4. **Interactive, Human-Crafted Web Platform** (`apps/web`) featuring live animated Client↔Server wire visuals, working GitHub OAuth & Connectors Hub, paste-your-config `.mcp.json` analyzer, live local proxy monitor with `HOLD` approvals, Security Dossier, Public Directory, and Verified MCP Trust Center.

---

## 1. MONOREPO LAYOUT

```text
tenon/
├── CLAUDE.md
├── MASTER_BLUEPRINT.md
├── Cargo.toml
├── crates/
│   ├── tenon-protocol/         # Agent-TCP wire frames (SYN/SYN-ACK/ACK/HOLD/RST), Ed25519 crypto + kid rotation, 64-bit replay bitmap, per-tool mcp-lock.json, SessionStore trait, SQLite WAL receipt actor
│   ├── tenon-scanner/          # Line-preserving lexical sanitizer, 25 calibrated OWASP/Anthropic rules, Lethal Trifecta graph builder, auto mcp-lock.json & tenon.toml generator, SARIF 2.1 + patch diffs
│   ├── tenon-proxy/            # V1 Client Proxy (stdio + HTTP), parallel taint barrier, nearest-parent path sandbox, scoped taint HOLD/approve, mid-session tools/list_changed guard, live local WebSocket bridge (:8789)
│   ├── tenon-shield/           # V3 Server Shield (reverse proxy), mutual handshake enforcer, sqlparser recursive CTE read-only guard, smart Origin/Host guard, response scrubber, rogue-client dropper
│   ├── tenon-cli/              # Unified static binary (`tenon scan | wrap | proxy | shield | lock | diff | keygen | doctor`)
│   └── tenon-worker/           # Axum HTTP + SSE API (:8788): priority GitHub zero-clone fetcher, live scan streaming, live protocol simulator, CI/gateway ingest
├── rules/opengrep/             # Optional OpenGrep YAML rules (auto-merged if `opengrep` binary exists)
├── deploy/
│   ├── Dockerfile.shield
│   ├── docker-compose.example.yml
│   └── action/action.yml
├── supabase/migrations/0001_init.sql
├── tests/fixtures/             # 4 realistic MCP test repos + mock vulnerable MCP server + false-positive regression fixtures
└── apps/web/                   # Next.js 15 (App Router, TypeScript, Tailwind CSS)
```

---

## 2. PROTOCOL & CONCURRENCY ENGINE (`tenon-protocol`, `tenon-proxy`, `tenon-shield`)

### A. Upgraded 3-Way Handshake ("Agent-TCP" over HTTPS Headers + JSON-RPC `_meta`)
Works cleanly through corporate VPNs, load balancers, and unmodified MCP clients/servers:
1. **`SYN` (Client Proxy → Server Shield):** `X-Tenon-Phase: SYN`, `X-Tenon-Client-Id`, `X-Tenon-Kid`, `X-Tenon-Expected-Lock-Hash`, `X-Tenon-Requested-Scope`, `X-Tenon-Timestamp` (±120s skew tolerance), `X-Tenon-Nonce`, `X-Tenon-Sig` (Ed25519).
2. **`SYN-ACK` (Server Shield → Client Proxy):** Verifies client signature against active or previous rotated key (`kid`), computes per-tool canonical SHA-256 hashes from upstream `tools/list`, strips hidden Unicode, returns signed `SYN-ACK` with `X-Tenon-Session-Id` and live per-tool lock map.
3. **`ACK` / `RST` (Client Proxy ↔ Server Shield):** Compares live per-tool hashes against local `mcp-lock.json`. On any mismatch:
   - In `strict` mode: emits **`RST` (`SCHEMA_DRIFT_RUG_PULL`)** immediately before the LLM sees the tool.
   - In `quarantine` mode: quarantines *only* the drifted tool so unrelated tools stay usable, alerting the user to inspect via `tenon lock --diff`.
4. **Mode 1 Single-Sided Edge Fallback:** Against third-party MCP servers without `tenon shield`, `tenon proxy` automatically runs local schema pinning, taint tracking, path sandboxing, and response scanning without breaking compatibility.
5. **Mid-Session Rug-Pull Guard:** Both `tenon-proxy` and `tenon-shield` intercept `notifications/tools/list_changed`, immediately re-fetch and re-hash `tools/list` against `mcp-lock.json`, and quarantine/`RST` on drift.

### B. All 7 Concurrency & False-Positive Safeguards (Built In From Day 1)
1. **Parallel Tool-Call Taint Barrier (Fixes TOCTOU Race):** Maintain `in_flight_untrusted: AtomicUsize` + `tokio::sync::Notify` per session. While any `UNTRUSTED_INPUT` call is in flight, any concurrent `WRITE_LOCAL`, `WRITE_REMOTE`, or shell call waits at the barrier until all in-flight untrusted responses finish scanning and update `taint_state`.
2. **64-Bit Sliding Replay Window + Write Flush Barrier:** `tenon-shield` tracks `X-Tenon-Seq` via a 64-bit sliding bitmap (WireGuard/IPSec pattern) so out-of-order concurrent HTTP/2 reads succeed while replayed packets fail immediately; `WRITE` calls and taint transitions enforce a strict ordering barrier.
3. **Scoped Taint + `--mode audit|enforce` (Prevents Dev Deadlocks):**
   - `--mode audit` observes, logs signed receipts, and streams events to the UI without blocking.
   - In `--mode enforce`, when a session flips `CLEAN → TAINTED`:
     - **Hard `BLOCK`:** Sensitive paths (`.env`, `.ssh`, `.aws`, `.bashrc`, `.zshrc`, `.git/hooks`), shell exec, path traversal, and unapproved external HTTP egress.
     - **Interactive `HOLD`:** Normal edits inside the allowed workspace pause and emit a live approval event over `ws://127.0.0.1:8789/ws` (and terminal prompt) with the exact untruncated diff so the human can click **Approve Once** or **Kill Session (`RST`)**.
4. **Nearest-Parent Path Canonicalization (Cross-Platform):** Canonicalize the nearest existing ancestor directory, lexically resolve remaining path components (blocking `..`), and strip Windows `\\?\` verbatim prefixes / macOS `/private` symlink mismatches so creating brand-new files inside the project workspace never false-positives.
5. **Recursive SQL AST Read-Only Guard (`tenon-shield`):** Configurable SQL dialect (`postgres` | `mysql` | `sqlite`) via `sqlparser`. Permits `SELECT`, `SHOW`, read-only `EXPLAIN`, and read-only CTEs (`WITH ... SELECT`), while recursively rejecting any data-modifying CTE (`WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d`), `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `COPY`, stacked queries (`;`), and `INTO OUTFILE`.
6. **Smart `Origin` / `Host` Guard & MCP Lifecycle Passthrough:** Enforce `Origin` allowlist strictly when an `Origin` header is present (blocking browser DNS rebinding); allow non-browser clients (Claude Code/Cursor/SDKs) with no `Origin` when authenticated via valid handshake/Host header. Pass MCP lifecycle frames (`initialize`, `ping`, `resources/list`, `notifications/*`) cleanly without false policy errors.
7. **Dedicated `mpsc` Receipt Actor + Atomic Quotas + Safe `stdio`:**
   - Single `tokio::sync::mpsc` actor signs chained Ed25519 receipts sequentially and writes to SQLite WAL (`PRAGMA busy_timeout = 5000;`).
   - Nonce replay checks and split burst quotas (generous `READ` bucket e.g. 120/min; tight `WRITE`/shell bucket e.g. 10/min) use atomic reserve-before-forward inside a single lock/entry.
   - Abstract session state behind a `SessionStore` trait (`InMemoryStore` + `PostgresStore` interface) so multi-replica `tenon-shield` pods share state cleanly.
   - Funnel all `stdio` JSON-RPC output through one serialized writer task and spawn a dedicated task draining child `stderr`.

### C. Local Live Telemetry & Approval WebSocket (`tenon-proxy` on `127.0.0.1:8789`)
- `GET /health` + `GET /ws` (WebSocket streaming every handshake, `CLEAN`/`TAINTED` transition, `ALLOW`/`BLOCK`/`HOLD`/`RST` receipt in real time to the browser dashboard).
- `POST /decisions/{request_id}` (`{ action: "approve_once" | "kill_session" }`) allowing the Web UI to resolve live `HOLD` gates instantaneously.

---

## 3. CALIBRATED STATIC SCANNER (`tenon-scanner`) & PRIORITY WORKER (`tenon-worker`)

### High-Precision Scanner Rules (Zero False-Positive Embarrassment)
1. **Line-Preserving Lexical Sanitizer:** Before running code-sink rules (`TENON-EXEC-01..04`), mask out `//`, `#`, `/* ... */`, string literals (`"..."`, `'...'`, `` `...` ``), and JS `/regex/` literals while keeping exact line numbers. Never flag detection patterns inside security tools or comments (e.g., `/\beval\s*\(/g`).
2. **Non-Production Path Filtering:** Skip (or emit non-scoring `INFO`) files under `tests/`, `__tests__/`, `test/`, `fixtures/`, `examples/`, `docs/`, `eval/`, `evals/`, `*-eval/`, `cases/`, `benchmarks/`, `*.test.*`, `*.spec.*`, and `check.cjs`.
3. **25 OWASP & Anthropic Rules:** Cover Tool Poisoning (`TENON-POISON-01..03`, requiring MCP/agent SDK context and ignoring localhost for `POISON-03`), Auth & Protocol (`TENON-AUTH-01..05`), Secrets (`TENON-SECRET-01..02`), Execution & Fake Read-Only SQL (`TENON-EXEC-01..04`, requiring dynamic/non-literal input for shell sinks), Schema Smuggling (`TENON-SCHEMA-01`), Supply Chain & Levenshtein Typosquatting (`TENON-SUPPLY-01..04`), Vector/Memory Tenant Isolation (`TENON-DATA-01`), Inter-Agent Auth (`TENON-AGENT-01`), Agent Guardrails (`TENON-GUARD-01..03`), and Lethal Trifecta Graph (`TENON-GRAPH-01`).
4. **Capped Scoring & Honest 20-Tile OWASP Matrix:**
   - Cap per-rule score deductions (max `-20` points per rule ID) so one pattern doesn't auto-fail an entire large repository.
   - Strictly enforce `passing + warnings + failing + runtime_only === 20`. Mark purely runtime OWASP categories (`ASI08` Cascading Failures, `ASI10` Rogue Agents) as `RUNTIME_ONLY` ("Enforced by Tenon Proxy/Shield") instead of misleading green checkmarks on static scans.
5. **Priority Zero-Clone Fetching (`tenon-worker`):**
   - Normalize any GitHub input (`https://github.com/owner/repo`, `github.com/owner/repo`, `owner/repo.git`, `/tree/...`, `owner/repo`) cleanly via shared parser.
   - Fetch recursive git tree in 1 API call; prioritize files before applying the web fetch cap (150 files): (1) `*mcp*.json`, `.claude/**`, `.cursor/**`, `tenon.toml`, `package.json`, `pyproject.toml`; (2) paths containing `mcp`, `server`, `tool`, `hook`, `agent`; (3) remaining production source files.
   - Return `total_repo_files` alongside `files_scanned` so the UI displays a transparent `Partial scan (150 / N files)` indicator whenever truncated.
   - Log every incoming scan and warn at startup if `GITHUB_TOKEN` is unset (60 req/hr limit). Surface real GitHub 404/403 errors to the UI.
6. **In-Browser `.mcp.json` Endpoint (`POST /v1/analyze/config`):** Accepts pasted `.mcp.json` / `.cursor/mcp.json` JSON, runs config-layer rules (typosquatting, unpinned `npx -y`, plaintext HTTP, hardcoded secrets, Lethal Trifecta), and returns findings + capability graph + ready-to-download wrapped `.mcp.json`, `tenon.toml`, and `mcp-lock.json`.

---

## 4. BILLION-DOLLAR HUMAN-CRAFTED INTERACTIVE WEB UI (`apps/web`)

### Visual Craft & Open-Source Library Stack
Design like a senior design engineer at **Linear, Stripe, Vercel, or Raycast**—every pixel deliberate, tactile, calm, and unmistakably human-made:
- **Open-Source Stack:**
  - `motion` (`motion/react`): Spring physics (`stiffness: 420, damping: 34, mass: 0.8`), `layoutId` shared indicators, animated SVG `pathLength` packet pulses along the Client↔Server wire, scroll-linked architecture reveals (`useScroll` + `useTransform`).
  - `lenis`: Silky inertial scroll respecting `prefers-reduced-motion`.
  - `@xyflow/react`: Bespoke styled dark/light technical schematic nodes (custom crisp hairline cards with status LEDs and animated orthogonal edges—never default React Flow white boxes).
  - `shiki`: Singleton cached on `globalThis` (zero cold-start stalls) for VS Code-grade code snippets, JSON-RPC wire frames, and unified diff patches.
  - `cmdk`: Global `⌘K` command bar (jump to scans, connectors, rules, run live attack simulation, paste config).
  - `sonner`: Crisp hardware-style toast confirmations.
  - `lucide-react` (1.5px stroke) + custom precision SVG architectural schematics & subtle cursor-tracking radial dot-grid background on hero blueprint canvas.
- **Unified Intelligence Card Rule (Zero Mode Toggles):**
  - Remove all "Plain English / Engineer View" toggle buttons across the entire app.
  - Every finding card and every live gateway event renders **one unified vertical dossier block**:
    - **Top Band (Human Clarity):** Crisp title, severity & OWASP chips, and a 3-column hairline summary strip (`What happened` · `What's at stake` · `How Tenon stops it`) in clear, jargon-free prose.
    - **Middle Band (Visual Attack Chain):** Responsive 3-step horizontal flow (`grid-cols-1 xl:grid-cols-3`, `min-w-0`, `break-words`—zero right-edge clipping).
    - **Bottom Band (Engineering Proof):** Exact `file:line`, Shiki syntax-highlighted snippet, deterministic unified git patch diff (with 1-click Copy Patch), and wire-level header/receipt details where applicable.

### Core Pages & Interactive Flows

1. **`/` — Interactive Visual Checkpoint & Instant Scanner:**
   - **Top Navigation Bar:** Brand mark (`Tenon`), links (`How It Works`, `Connectors`, `Directory`, `Trust Center`, `Dashboard`), theme toggle (Warm Technical Paper `#F7F6F2` / Carbon Obsidian `#090A0C`), `⌘K` trigger, and a real **"Connect GitHub"** button (opens Supabase GitHub OAuth or a clean local GitHub Repo/PAT Connect modal if Supabase env isn't set yet, showing connected avatar + 1-click repo dropdown).
   - **Hero Section:** Editorial serif headline (*"The two-sided trust layer between AI agents and everything they touch."*) paired with a tactile **Dual-Mode Input Bar** (Tab 1: `Scan GitHub Repo` with full URL support; Tab 2: `Paste .mcp.json` for instant browser config audit).
   - **Interactive Client ↔ Server Architecture Visualizer (Centrepiece — Both Layman & Technical):**
     - Full-width, interactive, animated schematic showing all 5 real stages on the wire:
       `[ AI Model & Host (Claude Code / Cursor) ]` ──▶ **`[ V1: Client Proxy (Your Laptop) ]`** ═══ *Agent-TCP 3-Way Handshake (`SYN` · `SYN-ACK` · `ACK`)* ═══ **`[ V3: Server Shield (Your VPC / Docker) ]`** ──▶ `[ Real MCP Server (Postgres / GitHub / Files) ]`
     - **Interactive Scenario Triggers** (powered by `tenon-worker` `/v1/simulate` backed by real `tenon-protocol` Rust state machine):
       1. **`1. Post-Scan Rug Pull`** — Watch a signed packet travel to the Server Shield, detect a 1-byte tool description mutation, flash vermilion, and snap an animated `RST` gate shut before Claude ever reads the poisoned tool.
       2. **`2. Poisoned GitHub Issue → File Attack`** — Watch `github.get_issue` pass (`CLEAN`), return poisoned text, flip the session badge across both gateways (`CLEAN → TAINTED`), and slam the local Client Proxy gate shut when hijacked Claude calls `write_file("~/.bashrc")`.
       3. **`3. Rogue Client Bypassing Proxy`** — Watch a compromised laptop attempt to hit the Postgres MCP server directly around the Client Proxy, and watch `tenon shield` drop the unauthenticated packet at the VPC boundary.
       4. **`4. Fake Read-Only SQL CTE Attack`** — Watch `WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d` get caught by `tenon shield`'s Rust SQL AST parser.
     - Directly beneath the animated wire: **Unified Step Inspector** displaying the plain-English narration *and* the exact live `X-Tenon-*` headers, `seq`, `taint_state`, and Ed25519 receipt hash side by side as each packet moves.
     - **Clickable Client-Side vs. Server-Side Breakdown:** Clean interactive two-column architectural blueprint showing *literally* how Claude Code plugs in (`tenon wrap` → `.mcp.json`) on the left and how companies install Server Shield (`docker-compose.yml` locking upstream port `:3000`) on the right, with copyable snippets.

2. **`/connect` — Interactive Connectors Hub (Zero Dead Ends):**
   - **GitHub Connector:** Connect via GitHub OAuth (or local PAT), browse your actual repositories live, click **Scan Now**, or generate a copy-pasteable `.github/workflows/tenon.yml` + README badge.
   - **Claude Code / Cursor / Windsurf Connector:** Interactive `.mcp.json` drop/paste zone → live topology preview + 1-click download of `tenon.toml`, `mcp-lock.json`, and wrapped `.mcp.json` + exact `tenon wrap` terminal command.
   - **Server Shield Connector (Docker / K8s / Cloud):** Interactive form (upstream URL, SQL dialect `postgres|mysql|sqlite`, enforcement mode `audit|enforce`, require mutual handshake toggle) → live-generated `docker-compose.yml`, `tenon.toml`, and `tenon keygen` setup script.
   - **Local Live Proxy Bridge Status:** Auto-detects `ws://127.0.0.1:8789/ws` with a live green pulse LED (*"Local tenon-proxy connected"*) or a 1-line command to start it.

3. **`/scan/[owner]/[repo]` — Unified Security Dossier:**
   - Instant SSE live streaming progress bar when scanning an uncached repo (morphing smoothly into the finished dossier via `AnimatePresence`).
   - Top instrument strip: Grade Stamp (`A+`–`F`), objective score, `files_scanned / total_repo_files` (with honest `Partial scan` pill if truncated), scan time (`ms`), Lock hash, and **Copy README Badge** (`/api/badge/[owner]/[repo]`).
   - **Honest 20-Tile OWASP Compliance Matrix** (`MCP01–10` + `ASI01–10`) with exact header math (`Passing · Warnings · Failing · Runtime Only` totaling 20) and click-to-filter.
   - Animated `layoutId` tabs: **Findings** (Unified Intelligence Cards + Shiki patches), **Capability Graph** (bespoke `@xyflow/react` Lethal Trifecta schematic), and **Lockfile & Policy** (downloadable `mcp-lock.json` + `tenon.toml` ready for `tenon proxy` / `tenon shield`).

4. **`/dashboard` — Live Gateway Control Plane & Interactive `HOLD` Inbox:**
   - **Live Local + Cloud Session Stream:** Connects to `ws://127.0.0.1:8789/ws` (and Supabase when configured) so developers see real-time Claude Code tool calls, taint transitions, and blocked attacks live in their browser—with interactive **Approve Once / Kill Session (`RST`)** cards whenever a `HOLD` gate triggers.
   - **Shadow MCP Inventory**, **Ed25519 Keypair & Token Manager** (`kid` rotation support), and **Slack/Discord Test Webhook** trigger.

5. **`/directory` & `/trust/[orgSlug]` — Public MCP Security Index & Verified Trust Center:**
   - Searchable, filterable public index seeded with real fixtures + live scanned repos.
   - Crisp public Verified MCP Trust Page (`/trust/[orgSlug]`) for SaaS vendors showing live 3-Way Handshake status, OWASP 20-tile scorecard, and `mcp-lock.json` integrity proof.

---

## 5. DATABASE SCHEMA (`supabase/migrations/0001_init.sql`)

Normalized PostgreSQL schema with strict RLS: `organizations`, `gateway_identities` (with `kid` and `rotated_from_id`), `repositories`, `scans` (storing `total_repo_files`, `files_scanned`, `owasp_matrix_json`, `graph_json`), `findings` (storing unified `human_summary_json`, `exploit_chain_json`, `unified_diff`), `mcp_lock_snapshots` (per-tool hashes + drift diff), `gateway_sessions`, `gateway_receipts`, `api_tokens` (SHA-256 hash only), and `trust_centers`.

---

## 6. 7-PHASE EXECUTION PLAN (EXECUTE ONE PHASE AT A TIME)

Stop after each Phase, run full terminal verification (`cargo test --workspace` / `npm run build`), fix all failures, and wait for user review before starting the next Phase.

- **Phase 1 — Workspace, Protocol & Hardened Crypto (`tenon-protocol` + `0001_init.sql`):**
  Scaffold Cargo workspace, Ed25519 signing/verification with `kid` rotation and ±120s skew window, 3-Way Handshake (`SYN`/`SYN-ACK`/`ACK`/`HOLD`/`RST`), 64-bit sliding replay bitmap, per-tool `mcp-lock.json` hashing/diffing, `SessionStore` trait, SQLite WAL `mpsc` receipt actor (`busy_timeout = 5000`), and Postgres migration. Verify with unit + concurrency hash-chain tests (`cargo test -p tenon-protocol`).
- **Phase 2 — High-Precision Static OWASP Scanner (`tenon-scanner`):**
  Build the line-preserving lexical sanitizer (JS/TS/Python/Go/Rust), non-production path exclusions, all 25 calibrated OWASP/Anthropic rules, Lethal Trifecta graph builder, capped scoring + honest 20-tile OWASP matrix (`RUNTIME_ONLY` states), `mcp-lock.json` + `tenon.toml` auto-generator, SARIF 2.1, unified human+engineer finding payload, and fixture tests including exact false-positive regression tests (`eval(` inside regex/string literals, `fetch(127.0.0.1).text()` in eval/test files). Verify with `cargo test -p tenon-scanner`.
- **Phase 3 — Hardened V1 Client Proxy, V3 Server Shield & CLI (`tenon-proxy`, `tenon-shield`, `tenon-cli`):**
  Build `tenon proxy` (parallel taint barrier, nearest-parent cross-platform path canonicalization, scoped taint with `HOLD` + `ws://127.0.0.1:8789/ws` live local bridge, `--mode audit|enforce`, serialized `stdio` + `stderr` drain, mid-session `tools/list_changed` guard), `tenon shield` (mutual handshake enforcer, recursive CTE `sqlparser` guard, smart `Origin`/`Host` check, atomic reserve-before-forward quotas/nonces, rogue-client dropper), and CLI (`scan`, `wrap`, `proxy`, `shield`, `lock`, `diff`, `keygen`, `doctor`). Write integration tests proving: (a) parallel untrusted-read + write cannot race past taint, (b) out-of-order `seq` within 64-bit window passes while duplicates fail, (c) creating a brand-new workspace file succeeds, (d) Postgres modifying CTE is blocked, (e) rug pull & mid-session `tools/list_changed` trigger `RST`/quarantine, (f) rogue client is dropped by `tenon shield`. Verify with `cargo test --workspace`.
- **Phase 4 — Worker API, SSE Streaming & Config Analyzer (`tenon-worker`):**
  Build Axum worker on `127.0.0.1:8788` with strict `parseGitHubRepo` normalization, priority GitHub Trees API zero-clone fetcher returning `total_repo_files`, `POST /v1/scan/stream` SSE, `POST /v1/analyze/config` (in-browser `.mcp.json` analyzer), `POST /v1/simulate` (running the real 4 attack scenarios through `tenon-protocol`), `POST /v1/ingest`, and real 404/403 error propagation. Verify with `cargo build` and live `curl` checks.
- **Phase 5 — Precision Interactive Web Foundation & Homepage (`apps/web`):**
  Initialize Next.js App Router + Tailwind + `motion` + `lenis` + `@xyflow/react` + `shiki` (`globalThis` singleton) + `cmdk` + `sonner` + `lucide-react`. Build Swiss Precision tokens (Warm Paper + Carbon Obsidian), top bar with working **Connect GitHub** button (OAuth + local PAT/repo picker modal), hero with `Scan GitHub Repo` + `Paste .mcp.json` dual bar, the **Interactive Animated Client ↔ Server 3-Way Handshake Architecture Visualizer** (4 clickable live attacks with animated SVG packet pulses + unified step inspector), and the interactive Client-Side vs. Server-Side installation schematic. Verify with `npm run build`.
- **Phase 6 — Unified Security Dossier & Connectors Hub (`apps/web`):**
  Build `/scan/[owner]/[repo]` (live SSE morphing, honest 20-tile OWASP matrix, `Partial scan` indicator, **Unified Intelligence Cards** with zero toggles and zero horizontal clipping, bespoke `@xyflow/react` Lethal Trifecta graph, downloadable `mcp-lock.json` & `tenon.toml`, `/api/badge/[owner]/[repo]`) and `/connect` (interactive GitHub, Claude Code `.mcp.json` live wrapper, Docker Server Shield generator, and local proxy WebSocket status indicator). Verify with `npm run build`.
- **Phase 7 — Live Control Plane, Trust Center, Packaging & `THREAT_MODEL.md`:**
  Build `/dashboard` (live `ws://127.0.0.1:8789/ws` real-time Claude Code feed + interactive `HOLD` Approve Once / Kill Session cards, Shadow MCP inventory, Ed25519 `kid` key manager, Slack/Discord test webhook), `/directory`, `/trust/[orgSlug]`, `deploy/Dockerfile.shield`, `deploy/docker-compose.example.yml`, `deploy/action/action.yml`, `.github/workflows/ci.yml`, `apps/web/.env.example` (plus `npm run doctor` script verifying `.env.local` and `127.0.0.1:8788`), and `THREAT_MODEL.md`. Run full end-to-end verification across Rust and Next.js.

Start with **Phase 1 only**. Inspect local toolchains (`cargo`, `node`, `git`), create the Phase 1 file tree, implement complete production-grade code with zero stubs, run `cargo test -p tenon-protocol`, and stop for review.