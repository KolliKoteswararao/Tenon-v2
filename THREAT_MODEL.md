# Tenon threat model

What Tenon defends, how, and where it stops. Read section (e) before relying on it.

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

The project's target is under 2 ms of overhead. The pure checks meet it at the
median; an allowed, path-bearing call including its durable receipt does not
(about 2.6 ms median here). Path resolution and fsync are filesystem costs and
differ by platform. No step calls a model or the network.

## (c) Scoped taint and the parallel TOCTOU barrier

A session starts `CLEAN`. It becomes `TAINTED`, and stays so, when it receives
output from a tool classified as reading outside input, or any response
containing text that gives the model orders.

In a tainted session in enforce mode:

- shell calls and calls to unapproved hosts are blocked;
- writes inside the workspace are held for a person, with the full change shown;
- reads inside the workspace still work, so the agent is not deadlocked.

Protected paths (`.env`, `.ssh`, `.aws`, shell startup files, `.git/hooks`) and
path traversal are refused in **any** session.

**The race.** Agents issue tool calls in parallel. A write sent just after an
untrusted read would be judged while the session still looks clean. The proxy
counts untrusted calls in flight as it reads them, and every write, shell or
network call waits until that count is zero. A call that is dropped without its
response being scanned taints the session: the barrier fails closed. If a
response never arrives, waiting writes are refused after 120 s.

`--mode audit` is the **default**. It records and reports but blocks and holds
nothing.

## (d) The SQL guard and the Origin/Host check

**SQL** (`tenon shield`). The query is parsed for the configured dialect, not
pattern-matched. Exactly one statement is allowed, and it must be a read. The
whole tree is walked, so a modifying statement inside a CTE or subquery
(`WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d`), `SELECT INTO`,
row locks, listed side-effect functions, and MySQL executable comments are
refused. What the parser cannot parse is refused.

It is a second layer, not your permission system. A function you defined with
side effects passes unless it is on the built-in list. Only arguments named
`sql`, `query` or `statement` are checked unless you list others. **Give the
server a read-only database role.**

**Origin and Host.** `Host` must be an expected value, which defeats DNS
rebinding. `Origin` is judged only when present: browsers send it, so a foreign
web page is refused, while command-line clients are not penalized for lacking
it. The check protects against web pages, not against local programs.

## (e) What Tenon does not solve yet

**Boundaries of the gateway**

- **Only MCP traffic.** An agent's built-in tools (its own shell, file editor,
  web fetch) do not pass through the proxy and are not restricted by it.
- **Taint is per server session.** `tenon wrap` runs one proxy process per
  server, each with its own taint state. Text read through a GitHub server does
  not taint the session of a filesystem server.
- **Classification is heuristic.** Whether a tool reads outside input or writes
  is judged from its name and description. A tool that returns attacker text
  under an innocent name, with no recognizable instruction in it, does not taint
  the session. Override classes in `tenon.toml`.
- **Reconnect clears taint.** By default a shield session ends after 30 minutes
  idle or 2 hours in total. Restarting the server process gives a new, `CLEAN` session,
  even though the model's context still holds what it read.
- **No process sandbox.** A stdio server runs with your user's rights. Path
  checks judge the arguments, not what the server then does, and a link swapped
  between check and use is not caught.

**Approvals**

- **Any local program can answer a `HOLD`.** The bridge on `127.0.0.1:8789`
  refuses foreign web origins, but a process on your machine sends no `Origin`
  and needs no password. It also sees every event, including request ids. An
  agent with an unrestricted shell outside the proxy could approve itself.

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
- **Some files are not scored**: tests, fixtures, examples, docs and benchmarks.
  Code that ships from such a folder is missed. Hosted scans read at most 150
  files of 1 MB each and say when they are partial.
- **A good grade is not an audit.** It says the rules found nothing.

**Local web platform**

- The worker has no sign-in. Keep it on loopback. With `GITHUB_TOKEN` set,
  anyone who can reach it can scan what the token can read.
- Completed scans, including code snippets from private repositories, are stored
  unencrypted in `.tenon/worker-cache.db`. Only repositories GitHub confirms as
  public are listed in the directory, but a private result is still served to
  whoever asks the worker for it by name.
- The built-in Trust Center organization is a demonstration: both ends of its
  handshake run inside your worker.
- Slack and Discord support sends a test message only; no alerts are sent
  automatically.
