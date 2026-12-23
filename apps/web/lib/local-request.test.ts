import assert from "node:assert/strict";
import { test } from "node:test";
import { isLocalRequest } from "./local-request.ts";

const ask = (headers: Record<string, string>) => isLocalRequest(new Headers(headers));

test("only a same-origin loopback page may act on this machine", () => {
  assert.ok(ask({ host: "127.0.0.1:4311", origin: "http://127.0.0.1:4311" }));
  assert.ok(ask({ host: "localhost:4311", "sec-fetch-site": "same-origin" }));
  assert.ok(!ask({ host: "tenon.example.com" }));
  assert.ok(!ask({ host: "127.0.0.1:4311", origin: "https://evil.test" }));
  assert.ok(!ask({ host: "127.0.0.1:4311", "sec-fetch-site": "cross-site" }));
  assert.ok(!ask({}));
});
