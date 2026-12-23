import assert from "node:assert/strict";
import test from "node:test";
import { parseCredential } from "./credential.ts";

test("only a well-formed stored credential is restored", () => {
  assert.deepEqual(parseCredential('{"token":"x"}'), { token: "x" });
  assert.deepEqual(parseCredential('{"username":"octo"}'), { username: "octo" });
  for (const bad of [null, "", "{", "null", "7", '{"token":5}', "{}"]) {
    assert.equal(parseCredential(bad), null, String(bad));
  }
});
