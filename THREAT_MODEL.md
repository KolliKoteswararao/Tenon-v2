# Tenon threat model

What Tenon defends, how, and where it stops. Read sections (e) and (g) before
relying on it.

**Adversary assumed:** text an outsider can write (issues, pages, documents, tool
descriptions) that steers a model; an MCP server that changes its tools after
approval; a client that tries to reach a server around the proxy; a web page
that tries to drive a local service.

**Not assumed:** a hostile operating system, a hostile user of this machine, or a
model that is trustworthy. Code running as your user can read Tenon's keys.

## (a) Why a 3-way handshake when TLS and OAuth exist?

They answer different questions.

| Layer | Answers | Does not answer |
|---|---|---|
| TLS | Is this channel private and untampered, and is this the host name I asked for? | Whether the tools on that host are the ones I approved |
| OAuth | Who is the user, and which API scopes did they grant? | Whether this process is the proxy, or whether the tool list changed |
| Tenon `SYN` / `SYN-ACK` / `ACK` | Is this a registered gateway key, and do the live tool hashes equal the lockfile? | Who the human is |

`SYN` is signed with the client's Ed25519 key and names the lockfile hash it
expects. `SYN-ACK` is signed with the shield's key, which the client pins in
`tenon.toml` and never learns from the server, and carries per-tool hashes of
what the upstream offers now. A mismatch resets or quarantines before the model
sees a tool. Every later request is signed over its payload hash and a sequence
number, checked against a 64-bit sliding replay window.

**You still need TLS.** Tenon signs the handshake and each request. It does not
sign or encrypt responses, and `tenon shield` listens in plain HTTP. Across any
network you do not control, terminate TLS in front of the shield. Tenon does not
do OAuth; keep whatever identifies your users.

## (b) Why deterministic Rust instead of a model in the loop?

A model that judges tool calls reads the attacker's text, so it can be argued
with by the same text. Its answers vary between runs, cost money per call, and
add a network round trip. Tenon's decisions come from parsers, hashes,
signatures and fixed rules: the same input gives the same verdict, and you can
read why.

The price is that Tenon does not understand intent. It knows that a session read
outside text and now wants to write; it cannot know whether the write is a good
idea. That question goes to a person (`HOLD`).

**Latency, measured** on one Windows 11 laptop, release build (p50 / p99):

| Step | p50 | p99 |
|---|---|---|
| Path and taint decision for a call with a file path | 1.1 ms | 2.9 ms |
| SQL read-only check | 0.03 ms | 0.07 ms |
| Signing a 4 KB request | 0.05 ms | 0.1 ms |
| Writing the signed receipt to SQLite, with fsync | 1.5 ms | 2.9 ms |

In short: about 1.1 ms for the policy check, and about 2.6 ms of Tenon's own work
for an allowed, path-bearing call including its signed receipt in SQLite. Seen
from the client, `tenon proxy` in front of a local stdio server added 4.0 to
4.6 ms per call (p50, five runs), which includes the two extra pipe hops. Path
resolution and fsync are filesystem costs and differ by platform. No step calls
a model or the network.

## (c) Scoped taint and the parallel TOCTOU barrier

A session starts `CLEAN`. It becomes `TAINTED`, and stays so, when it receives
output from a tool classified as reading outside input, or any response
containing text that gives the model orders.

In a tainted session in enforce mode:

- shell calls and calls to unapproved hosts are blocked;
- writes inside the workspace are held for a person, with the full change shown;
- reads inside the workspace still work, so the agent is not deadlocked.

Protected paths (`.env`, `.ssh`, `.aws`, `.npmrc`, `.netrc`,
`.git-credentials`, `.kube`, `.docker`, `.config/gcloud`, shell and PowerShell
profiles, `.git/hooks`) and path traversal are refused in **any** session, as are
network paths (`\\host\share`, `//host`, `file://host`), before the filesystem
is touched. Writes to the files that control the gateway or the agent
(`tenon.toml`, `mcp-lock.json`, `.mcp.json`, `.cursor`, `.claude`,
`.git/config`) are refused too. A tainted session cannot read outside the
workspace unless the path is under `sandbox.allow_read_roots`.

**Siblings share taint.** Proxies in one workspace that reach the same bridge
tell each other: a tainted read through one server restrains writes through the
others. They prove to each other that they hold the run's bridge secret.

**The race.** Agents issue tool calls in parallel. A write sent just after an
untrusted read would be judged while the session still looks clean. The proxy
counts untrusted calls in flight as it reads them, and every write, shell or
network call waits until that count is zero. A call that is dropped without its
response being scanned taints the session: the barrier fails closed. If a
response never arrives, waiting writes are refused after 120 s.

`--mode audit` is the **default**. It records and reports but blocks and holds
nothing.

## (d) The SQL guard and the Origin/Host check

**SQL** (`tenon shield`). Only tools listed in `[sql] tools` are treated as SQL
tools, and a shell or network tool is never downgraded to a read. The query is parsed for the configured dialect, not
pattern-matched. Exactly one statement is allowed, and it must be a read. The
whole tree is walked, so a modifying statement inside a CTE or subquery
(`WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d`), `SELECT INTO`,
row locks, MySQL executable comments, `U&` identifiers, and every function not on
a list of pure scalar and aggregate functions are refused. What the parser cannot
parse is refused.

It is a second layer, not your permission system. Your own functions are refused
along with everything else unlisted. A function you defined under a listed
name (an overload) still passes. Every text argument of a listed SQL tool that
could be SQL is checked; for other tools, only arguments named `sql`, `query` or
`statement`, or the names you list. **Give the server a read-only database
role.**

**Pinned text.** `mcp-lock.json` also pins each server's `instructions` and
prompt definitions. What a prompt returns when fetched is not pinned.

**Origin and Host.** `Host` must be an expected value, which defeats DNS
rebinding. `Origin` is judged only when present: browsers send it, so a foreign
web page is refused, while command-line clients are not penalized for lacking
it. The check protects against web pages, not against local programs.

## (e) What Tenon does not solve yet

**Boundaries of the gateway**

- **Only MCP traffic.** An agent's built-in tools (its own shell, file editor,
  web fetch) do not pass through the proxy and are not restricted by it.
- **Shared taint needs the bridge.** One port serves one workspace. A second
  workspace on the same port, or any proxy whose port is held by something that
  cannot prove the secret, shares no taint and refuses `HOLD` calls. With
  `--bridge off` nothing is shared. Shared taint is lost when every proxy of the
  workspace has exited.
- **Classification is heuristic.** Whether a tool reads outside input or writes
  is judged from its name and description. A tool that returns attacker text
  under an innocent name, with no recognizable instruction in it, does not taint
  the session. Override classes in `tenon.toml`.
- **Restart clears taint.** A shield session ends after 30 minutes idle or 2
  hours in total by default. The proxy opens a new one and declares its own
  taint. Taint that only the shield had noticed (for example from its own tool
  class overrides) is not carried. Restarting the server process still gives a
  `CLEAN` session, even though the model's context still holds what it read.
- **No process sandbox.** A stdio server runs with your user's rights. Path
  checks judge the arguments, not what the server then does, and a link swapped
  between check and use is not caught.
- **One protocol era per pin.** `tenon lock` pins what the server says when
  asked the way it asks: `server/discover` first, `initialize` if the server
  does not know it. A server that speaks both and describes its tools
  differently in each reads as changed to a client of the other one.
- **Parts of the stateless protocol pass unchecked.** The `inputResponses` a
  client sends back for an `input_required` result are not checked the way tool
  arguments are. Over `--listen`, progress and log notifications for a
  stateless request are not delivered to it.

**Approvals**

- **A program running as you can answer a `HOLD`, or undo.** The bridge on
  `127.0.0.1:8789` requires the per-run secret in `.tenon/bridge.token`, which
  only your user can read, and refuses foreign web origins. Anything running as
  your user can read that file, so an agent with an unrestricted shell outside
  the proxy could still approve itself.
- **The local web app can hand out that secret.** In `local` mode,
  `POST /api/bridge/token` on port 4311 returns `.tenon/bridge.token` (or
  `TENON_BRIDGE_TOKEN_FILE`) to a same-origin request from a loopback page, and
  only when the proxy on 8789 proves it holds the same secret. Those checks stop
  web pages and tools that can only fetch a URL. They do not stop a local program
  that writes its own headers, including one run by **another user of the same
  machine**, or one that may reach the network but not read your files. While
  the web app runs, the owner-only file does not protect the secret from them.
  Do not run it on a shared machine.

**Scale**

- **One shield replica.** Sessions, replay windows, nonces and quotas are held
  in memory. A `SessionStore` trait exists; there is no shared Postgres
  implementation. Behind a load balancer, replicas would not share nonces or
  quotas, and a restart forgets them.

**Evidence**

- **Backdated and removed receipts.** The chain exposes edits, reordering and
  gaps. Removal of the newest rows, or a rewrite by whoever holds the signing
  key (stored beside the database), is visible only against a head hash kept
  elsewhere. Tenon does not anchor it remotely, and the CLI has no command to
  verify a chain yet; `verify_chain` is a library function.

**Static scanner**

- **No data-flow analysis.** Rules are lexical and judge the call site. A value
  that becomes attacker-controlled through several functions or files can be
  missed, and a harmless dynamic value can be flagged.
- **Some files are not scored**: tests, fixtures, examples, docs, benchmarks
  and build output. Code that ships from such a folder is missed. Hosted scans
  read at most 150 files of 1 MB each and 20 MB in all. A report is marked
  partial when an eligible file is skipped for any of these limits or is not
  UTF-8.
- **Supabase `anon` keys are reported as information only.** A JWT whose claims
  say `role: anon` and `iss: supabase` costs nothing. Whether that key is safe
  depends on row level security, which the scanner does not check.
- **Local checks are taken at their word.** A containment check, a path
  validator or a credential check near a call silences the finding, whether or
  not it is correct.
- **Variable indirection is mostly out of scope.** The static scanner is
  lexical and does not trace a caller's input into another variable for file
  paths: after `const p = args.p`, a read of `p` is not reported as a read of
  the caller's path.
- **The SQL rule is narrow.** JavaScript, TypeScript and Python, in files that
  use MCP. It follows local variables, but a query assembled in another
  function or file, or from fragments pushed into a list, is missed. A helper
  that only ever receives constants is still flagged.
- **A good grade is not an audit.** It says the rules found nothing.

**Web platform**

- The worker has no user accounts. One `TENON_OPERATOR_TOKEN` reads results not
  confirmed public and, on a network address with `GITHUB_TOKEN` set, is needed
  to scan; the worker will not start there without it, unless
  `TENON_GITHUB_PUBLIC_ONLY=true`. On loopback, any local program can scan what
  `GITHUB_TOKEN` can read.
- `TENON_GITHUB_PUBLIC_ONLY=true` lifts that rule. The worker then reads a
  repository only if GitHub's metadata says `"private": false`, answers 404
  otherwise, and stores nothing it cannot confirm is public. It cannot see what
  the token is scoped to, so this check is a second barrier: scope the token to
  public repositories, read-only. File contents are downloaded from the raw host
  without the token, by branch name, so a push during a scan can mix two
  versions or fail it. Anyone who can reach the worker spends the token's quota.
  The per-address request limit and the cap on concurrent scans are the only
  brakes, and a caller with many addresses gets past the first. A repository
  made private later keeps a report already stored and listed, until it ages out
  of the 1,000-scan cache or the cache file is deleted.
- The web app does not send the operator token, so it cannot reopen a private
  repository's stored result, and it cannot scan on a networked worker that has
  `GITHUB_TOKEN` set and the flag off.
- A hosted build (`NEXT_PUBLIC_TENON_MODE=hosted`) has no live telemetry,
  approvals or config inventory. Its worker is shared by every visitor.
- The Content Security Policy allows inline scripts (Next.js needs them without a
  per-request nonce). It limits where a page may connect and who may frame it; it
  is not a defence against injected script. A GitHub token typed into the site
  stays in `sessionStorage` until the tab closes.
- The badge is a dated static result. It does not expire and is not refreshed
  when the repository changes.
- Supabase has no writer in v1: nothing creates organizations or records scans,
  and the key registry is hidden unless `NEXT_PUBLIC_TENON_SUPABASE_WRITER=1`.
  Trust page slugs for Tenon and well known brands are reserved, but names are
  not verified against domain ownership. Users can add and revoke key records
  but not delete or revive them; deleting an organization still removes them,
  and a revoked public key can be added again under another client id.
- Request limits are per connecting address. Behind a reverse proxy every caller
  shares one unless `TENON_TRUST_PROXY` (`fly` or `xff`) names which header to
  believe. Those headers are only as good as the network: a caller who reaches
  the worker without passing the proxy picks its own address and escapes the
  limit. `xff` skips private hops, so a caller already inside the private network
  can do the same. Setting it also makes a loopback worker count as networked for
  the `GITHUB_TOKEN` rule. A proxy in front of a loopback worker with the setting
  off is not detected. The worker does not terminate TLS.
- Completed scans, including code snippets from private repositories, are stored
  unencrypted in `.tenon/worker-cache.db`. Only repositories GitHub confirms as
  public are listed in the directory or served without the operator token.
- The built-in Trust Center organization is a demonstration: both ends of its
  handshake run inside your worker.
- Slack and Discord support sends a test message only; no alerts are sent
  automatically.

## (f) Fixed after the 2026-12-23 audit

The audit's findings (C critical, H high, M medium) and where they stand. Each
line is what the code does now; the limits above still apply.

**Batch 1: gateway**

- C1 An argument named `query` no longer turns a shell or network tool into a
  read; only tools listed in `[sql] tools` are SQL tools.
- H1 A `tools/call` without an id is dropped unless it is a notification.
- H2, H3 Path checks cover every non-content argument, spaces or not; writes to
  the gateway's and agent's control files and reads of more credential files are
  refused. Lookalike spellings are folded before matching.
- H4 Network paths are refused before the filesystem is touched.
- H5 A tainted session judges scheme-less destinations as hosts.
- H6 The bridge requires a per-run secret, relays prove they hold it, and port
  3000 is no longer trusted.
- H8 SQL allows only listed pure functions and refuses `U&` identifiers.
- M1, M5, M6, M7, M8 Redaction skips only typed media blocks; hidden characters
  are shown in approval diffs; expired shield sessions renew; a relay takes over
  a dead bridge; server instructions and prompts are pinned.
- Taint is shared between proxies of one workspace.

**Batch 2: scanner and worker**

- C2 Private results need the operator token, and a networked worker with
  `GITHUB_TOKEN` will not start without one (or, added later, without
  `TENON_GITHUB_PUBLIC_ONLY=true`, which refuses private repositories).
- C3, M3 Lexer and rule bypasses closed and the known false positives removed;
  a critical finding caps the grade.
- H9 Scan concurrency, size and rate limits; simulated receipts are not stored.
- M2, M4 More credential formats are redacted; any skipped file marks a report
  partial.
- Internal errors are no longer returned to clients.

**Batch 3: web, database, packaging**

- Supabase public `anon` keys are information, not a critical secret.
- H7 Security headers and CSP on every response; `X-Powered-By` removed.
- H6 The dashboard authenticates to the bridge, on port 4311.
- H10 Separate `local` and `hosted` builds; hosted never falls back to the
  visitor's loopback, and `/api/inventory` and the bridge routes return 404.
- M9 Sign-in scope is described honestly; a rejected stored token is cleared.
- M10, M11 The unwritable key registry is hidden; "Verified" needs a live
  attestation; brand slugs are reserved.
- M12 Key records allow insert and one-way revocation only.
- Badges say "Static · 0 findings" with a date, and `partial` when it applies.
- A stalled or dropped scan stream ends with a readable message.
- Actions and base images are pinned by digest; CI builds both images.


## (g) Undo: what it stores and where it stops

**Order.** Framing and lockfile checks, then the path, secret, control-file and
egress guards, then the blast-radius limits, then the lane, then the snapshot.
A refused call is never read, so the undo log cannot be used to copy a protected
file.

**What is on disk.** `.tenon/receipts.db` holds a write-ahead frame per changed
file: path, hashes, status, and for an external write its arguments (values
under secret-looking names redacted) and captured values (kept as they are).
`.tenon/blobs/` holds **unencrypted copies of file contents** from before each
change. On Unix the folder is `0700` and each file `0600`; on Windows they
inherit the workspace's permissions. `.tenon` is on the deny list, so calls
through the proxy cannot read it. Anything else running as you can. Tenon puts a
`.gitignore` of `*` in the folder when it creates keys, the bridge token or
snapshots there, unless one exists, so `git add` does not pick them up. It does
not untrack files already committed, and `git add -f` still adds them.

**Bounds.** A file over `max_snapshot_bytes` (5 MB) is not read into the store:
the call is held, or refused with `on_limit = "refuse"`. All snapshots together
stay under `max_blob_bytes` (256 MB). Changes older than `retention_days` (7)
cannot be undone.

**Restoring is as guarded as writing.** Every path is checked again at undo time:
inside the workspace, not denied, not a control file, not a symbolic link, and
still resolving to the place that was snapshotted. So a link swapped in after the
write refuses the undo, `--force` or not. `--force` overrides only the content
check. A workspace never reads another's frames, and each undo appends its own
signed `UNDO` receipt, so a second undo does nothing.

**Where it stops**

- **A narrow race remains.** A local program that swaps a parent folder between
  the last path check and the write is not caught.
- **Only files the call names.** A tool that changes other files as a side
  effect, a server with another working directory, or a shell command is not
  covered. Shell and unclassified calls are `L3`.
- **Lanes come from tool names.** A tool that borrows a known name and does
  something else is snapshotted as if it were honest. `[lanes]` overrides.
- **An approved `L3` call has no snapshot**, with one exception: a file write
  that taint alone escalated is snapshotted after the approval, as the files are
  at that moment, and through the same path checks. An external write approved in
  a tainted session records no inverse call.
- **Content only.** Restoring keeps the Unix mode and the Windows read-only
  flag, but not ownership, ACLs, extended attributes or hard links.
- **External compensators are not atomic.** The inverse call is an ordinary call
  to someone else's system: it can fail, half succeed, or be too late (the
  email was read). Tenon makes it once and reports what the server said. Its
  arguments are built from values the server returned, so a hostile server can
  aim it elsewhere: read `--dry-run` first. It is not held, because a person
  asked for it, but a `BLOCK` still applies.
- **An interrupted call** leaves a `PENDING` frame. Its effect is unknown.
- **Limits are per session and in memory.** Restarting the proxy starts the
  blast-radius counters again. In audit mode they stop nothing.
- **The routes.** `GET /history` and `POST /undo` on `127.0.0.1:8789` need the
  bridge secret, with the same `Host` and `Origin` checks as approvals. The web
  app's `/api/bridge/history` and `/api/bridge/undo` take the token from the
  page, send it only to a listener that proves it holds it, and return 404 in a
  hosted build.
