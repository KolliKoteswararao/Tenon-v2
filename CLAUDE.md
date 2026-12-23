# CLAUDE.md — TENON ENGINEERING & DESIGN CONSTITUTION

You are building **Tenon**, a deterministic (zero-AI in the hot path) dual-sided MCP & AI Agent security platform: Static OWASP Scanner + Client Proxy (`tenon proxy`) + Server Shield (`tenon shield`) + Human-Crafted Interactive Web Platform (`apps/web`).

## Hard Rules (Never Violate)
1. **Zero AI in the Security Path:** All static scanning, 3-Way Handshake verification, schema hashing, taint tracking, path sandboxing, and SQL AST parsing MUST be 100% deterministic Rust (~1.1 ms policy check / ~2.6 ms end-to-end with a signed SQLite receipt, $0 token cost).
2. **Zero False-Positive Slop in `tenon-scanner`:**
   - Always run code-sink rules (`eval`, `exec`, `spawn`, `subprocess`, `open`) against a line-preserving lexical sanitizer that blanks comments, string literals, and JS `/regex/` literals. Never flag regex definitions or comments as RCE.
   - Ignore non-production directories (`tests/`, `__tests__/`, `fixtures/`, `examples/`, `docs/`, `eval/`, `evals/`, `*-eval/`, `cases/`, `benchmarks/`, `*.test.*`, `*.spec.*`, `check.cjs`) from scoring.
   - MCP/LLM rules (e.g., raw `.text()` returned to LLM) require genuine MCP/agent SDK context in the file and must ignore `127.0.0.1` / `localhost`.
3. **Zero Concurrency Shortcuts in Rust:**
   - Parallel tool-call taint barrier (`in_flight_untrusted` + `tokio::sync::Notify`) is mandatory.
   - Use a 64-bit sliding replay bitmap for concurrent reads on `tenon-shield`, not brittle `seq == last + 1`.
   - Route all Ed25519 receipt chaining + SQLite WAL writes through a single `mpsc` actor task with `busy_timeout = 5000`.
   - Serialize all `stdio` writes through one writer task and always drain child `stderr`.
4. **Windows & Local Dev Reliability:**
   - Always default local service URLs to `http://127.0.0.1:8788` (worker) and `ws://127.0.0.1:8789` (local proxy bridge)—NEVER `localhost` (prevents Windows Node IPv6 `::1` ECONNREFUSED).
   - Cache the `shiki` highlighter as a singleton on `globalThis` so pages never stall for 2–3 seconds per render.
   - Never fall back silently to a generic "worker disconnected" screen on a GitHub 404/403; always surface the real error.
5. **Human-Crafted, Anti-AI-Slop UI Rules:**
   - **NO** separate "Plain English" / "Engineer View" toggle buttons. Every finding and wire event presents both the human explanation and the exact engineering proof in one single, scannable architectural block.
   - **NO** purple/pink/cyan neon gradients, glowing orbs, sparkle icons (`✨`), floating 3D robots, generic SaaS icon grids, or buzzword marketing copy.
   - Aesthetic: **Swiss Precision Instrumentation** (Linear / Stripe / Vercel / Raycast craft). Warm technical paper light mode (`#F7F6F2`) + Obsidian dark mode (`#090A0C`), crisp `1px` hairlines, subtle interactive dot-grid & animated SVG wire beams, `Instrument Serif` + `Geist` + `JetBrains Mono` (`tabular-nums`), functional signal accents only: Forest `#157F4A` (`CLEAN`), Amber `#B45309` (`TAINTED`/`HOLD`), Vermilion `#D94414` (`BLOCK`/`RST`).
   - Prevent horizontal card clipping everywhere (`min-w-0`, responsive grids, `overflow-x-auto` only on code blocks).
6. **Verification Gate:** Never declare a Phase done without running `cargo test --workspace` (load Visual Studio `vcvars64.bat` on Windows if `cl.exe` is missing from PATH) and `npm run build` in `apps/web`, fixing every error and warning.