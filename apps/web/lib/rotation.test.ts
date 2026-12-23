import assert from "node:assert/strict";
import { test } from "node:test";
import { keyId, rotationToml } from "./rotation.ts";

const oldKey = "a".repeat(64);
const newKey = "b".repeat(64);
const form = { clientId: "laptop", oldKey, newKey, graceHours: 2, compromised: false };

test("a rotation keeps the old key for the grace period", () => {
  const toml = rotationToml(form, 1000)!;
  assert.match(toml, /^\[clients\.laptop\]\npublic_key = "b{64}"\n/);
  assert.ok(toml.includes(`accept_until_ms = ${1000 + 7_200_000}`));
});

test("a compromised key is revoked, not retired", () => {
  const toml = rotationToml({ ...form, compromised: true }, 0)!;
  assert.ok(toml.includes(`revoked = ["${oldKey}"]`));
  assert.ok(!toml.includes("previous"));
});

test("unusable keys give no config", () => {
  assert.equal(rotationToml({ ...form, newKey: "xyz" }, 0), null);
  assert.equal(rotationToml({ ...form, newKey: oldKey }, 0), null);
});

test("the key id is the start of the key's SHA-256", async () => {
  // SHA-256 of 32 zero bytes begins 66687aadf862bd77.
  assert.equal(await keyId("0".repeat(64)), "66687aadf862bd77");
});
