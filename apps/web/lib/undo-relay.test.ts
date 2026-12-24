import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { test } from "node:test";
import { relayHistory, relayUndo } from "./undo-relay.ts";

const SECRET = "ab".repeat(32);
const sha = (text: string) => createHash("sha256").update(text).digest("hex");

/** A bridge that proves it holds `secret` and records what else it is sent. */
async function hub(secret: string, status = 200) {
  const seen: { method?: string; url?: string; authorization?: string; body: string }[] = [];
  const server = createServer((request, response) => {
    const url = new URL(request.url!, "http://x");
    if (url.pathname === "/health") {
      const nonce = url.searchParams.get("challenge");
      response.end(JSON.stringify({ proof: sha(`${secret}\nhealth\n${nonce}\n${sha("")}`) }));
      return;
    }
    let body = "";
    request.on("data", (chunk) => (body += chunk));
    request.on("end", () => {
      const { authorization } = request.headers;
      seen.push({ method: request.method, url: request.url, authorization, body });
      response.writeHead(status, { "content-type": "application/json" });
      response.end('{"items":[]}');
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as { port: number };
  return { url: `http://127.0.0.1:${port}`, seen, close: () => server.close() };
}

const own = {
  host: "127.0.0.1:4311",
  origin: "http://127.0.0.1:4311",
  "sec-fetch-site": "same-origin",
  authorization: `Bearer ${SECRET}`,
};

const ask = (headers: Record<string, string>, body: unknown = {}) =>
  new Request("http://127.0.0.1:4311/api/bridge/undo", {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });

test("only the dashboard, holding the token, reaches the proxy", async () => {
  const bridge = await hub(SECRET);
  const anonymous = { host: own.host, origin: own.origin, "sec-fetch-site": own["sec-fetch-site"] };
  for (const relay of [relayUndo, relayHistory]) {
    assert.equal((await relay(ask({ ...own, origin: "https://evil.test" }), bridge.url)).status, 403);
    assert.equal((await relay(ask({ host: own.host, authorization: own.authorization }), bridge.url)).status, 403);
    assert.equal((await relay(ask(anonymous), bridge.url)).status, 401);
    assert.equal((await relay(ask({ ...own, authorization: "Bearer nope" }), bridge.url)).status, 401);
  }
  assert.equal(bridge.seen.length, 0);
  bridge.close();
});

test("the token is never sent to whatever cannot prove it holds it", async () => {
  const other = await hub("cd".repeat(32));
  assert.equal((await relayUndo(ask(own, { receipt: "r" }), other.url)).status, 502);
  assert.equal(other.seen.length, 0);
  other.close();
});

test("undo forwards only a receipt and force, and passes the answer through", async () => {
  const bridge = await hub(SECRET, 409);
  const response = await relayUndo(
    ask(own, { receipt: "r1", force: true, session: "everything", last: 99 }),
    bridge.url,
  );
  assert.equal(response.status, 409);
  assert.deepEqual(await response.json(), { items: [] });
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(bridge.seen[0]?.url, "/undo");
  assert.equal(bridge.seen[0]?.authorization, `Bearer ${SECRET}`);
  assert.deepEqual(JSON.parse(bridge.seen[0]!.body), { receipt: "r1", force: true });
  assert.equal((await relayUndo(ask(own, { force: true }), bridge.url)).status, 400);
  assert.equal(bridge.seen.length, 1);
  bridge.close();
});

test("history asks for a bounded page", async () => {
  const bridge = await hub(SECRET);
  assert.equal((await relayHistory(ask(own), bridge.url)).status, 200);
  assert.equal(bridge.seen[0]?.method, "GET");
  assert.equal(bridge.seen[0]?.url, "/history?limit=100");
  bridge.close();
});
