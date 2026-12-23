import assert from "node:assert/strict";
import { test } from "node:test";
import { diagnose, parseEnv } from "./doctor.mjs";

const worker = { service: "tenon-worker", version: "0.1.0", github_token: true };
const level = (checks, name) => checks.find((c) => c.name === name).level;

test("env files are read like Next reads the simple cases", () => {
  assert.deepEqual(parseEnv('# c\nA=1\r\nexport B="two"\n\nbad line\nC='), {
    A: "1",
    B: "two",
    C: "",
  });
});

test("only a broken setup fails; optional parts warn", () => {
  const ready = diagnose({ env: null, worker, proxy: null, shellToken: false });
  assert.deepEqual(
    ready.map((c) => c.level),
    ["warn", "ok", "warn", "ok"],
  );
  const broken = diagnose({
    env: { TENON_WORKER_URL: "http://localhost:8788" },
    worker: null,
    proxy: null,
    shellToken: true,
  });
  assert.equal(level(broken, ".env.local"), "fail");
  assert.equal(level(broken, "worker"), "fail");
  assert.equal(level(broken, "GITHUB_TOKEN"), "warn");
});
