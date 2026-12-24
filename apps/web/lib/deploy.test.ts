import assert from "node:assert/strict";
import test from "node:test";
import config, { resolveMode, resolveWorkerUrl, securityHeaders } from "../next.config.ts";

test("mode defaults to local, to hosted on Vercel, and rejects typos", () => {
  assert.equal(resolveMode({}), "local");
  assert.equal(resolveMode({ VERCEL: "1" }), "hosted");
  assert.equal(resolveMode({ NEXT_PUBLIC_TENON_MODE: "local", VERCEL: "1" }), "local");
  assert.throws(() => resolveMode({ NEXT_PUBLIC_TENON_MODE: "Hosted" }), /local.*hosted/);
});

test("hosted mode never falls back to the visitor's own machine", () => {
  assert.throws(() => resolveWorkerUrl({}, "hosted"), /TENON_WORKER_URL/);
  assert.equal(resolveWorkerUrl({}, "local"), "http://127.0.0.1:8788");
  assert.equal(
    resolveWorkerUrl({ TENON_WORKER_URL: "https://w.example.test/" }, "hosted"),
    "https://w.example.test",
  );
});

const headers = (mode: "local" | "hosted") =>
  new Map(
    securityHeaders({
      mode,
      workerUrl: "https://w.example.test/api",
      supabaseUrl: "https://p.supabase.co",
      dev: false,
    }).map((h) => [h.key, h.value]),
  );

test("every response forbids framing and sniffing", () => {
  const found = headers("local");
  assert.equal(found.get("X-Frame-Options"), "DENY");
  assert.equal(found.get("X-Content-Type-Options"), "nosniff");
  assert.equal(found.get("Referrer-Policy"), "no-referrer");
  const csp = found.get("Content-Security-Policy")!;
  assert.match(csp, /frame-ancestors 'none'/);
  assert.ok(!csp.includes("unsafe-eval"));
});

test("connect-src lists only what the app calls", () => {
  const connect = (mode: "local" | "hosted") =>
    /connect-src ([^;]+)/.exec(headers(mode).get("Content-Security-Policy")!)![1];
  assert.equal(
    connect("local"),
    "'self' https://w.example.test https://api.github.com https://p.supabase.co http://127.0.0.1:8789 ws://127.0.0.1:8789",
  );
  assert.equal(
    connect("hosted"),
    "'self' https://w.example.test https://api.github.com https://p.supabase.co",
  );
});

test("/scan lands on the scan box instead of a 404", async () => {
  assert.deepEqual(await config.redirects!(), [
    { source: "/scan", destination: "/#scan", permanent: false },
  ]);
});
