import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { isDashboardPost, readBridgeToken } from "./bridge-token.ts";

const SECRET = "ab".repeat(32);
const sha = (text: string) => createHash("sha256").update(text).digest("hex");

/** A bridge that answers the challenge with `secret`, as `tenon proxy` does. */
async function hub(secret: string) {
  const server = createServer((request, response) => {
    const nonce = new URL(request.url!, "http://x").searchParams.get("challenge");
    response.end(
      JSON.stringify({ service: "tenon-proxy", proof: sha(`${secret}\nhealth\n${nonce}\n${sha("")}`) }),
    );
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as { port: number };
  return { url: `http://127.0.0.1:${port}`, close: () => server.close() };
}

async function tokenFile(text: string) {
  const file = path.join(await mkdtemp(path.join(tmpdir(), "tenon-")), "bridge.token");
  await writeFile(file, text);
  return file;
}

test("the secret is handed out only when the listening proxy holds it", async () => {
  const good = await hub(SECRET);
  const other = await hub("cd".repeat(32));
  const file = await tokenFile(`${SECRET}\n`);
  assert.deepEqual(await readBridgeToken(file, good.url), { ok: true, token: SECRET });
  const refused = await readBridgeToken(file, other.url);
  assert.ok(!refused.ok && /different/.test(refused.error));
  good.close();
  other.close();
});

test("a missing or malformed token file says so", async () => {
  const missing = await readBridgeToken(path.join(tmpdir(), "no-such", "bridge.token"), "http://127.0.0.1:1");
  assert.ok(!missing.ok && /TENON_BRIDGE_TOKEN_FILE/.test(missing.error));
  const bad = await readBridgeToken(await tokenFile("not a token"), "http://127.0.0.1:1");
  assert.ok(!bad.ok);
});

test("only the dashboard's own script may ask", () => {
  const ask = (headers: Record<string, string>) => isDashboardPost(new Headers(headers));
  const own = {
    host: "127.0.0.1:4311",
    origin: "http://127.0.0.1:4311",
    "sec-fetch-site": "same-origin",
  };
  assert.ok(ask(own));
  assert.ok(!ask({ host: own.host }));
  assert.ok(!ask({ ...own, "sec-fetch-site": "none" }));
  assert.ok(!ask({ ...own, origin: "http://127.0.0.1:3000" }));
  assert.ok(!ask({ ...own, host: "evil.test", origin: "http://evil.test" }));
});
