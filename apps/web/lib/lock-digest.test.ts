import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { lockDigest, matrixOf } from "./lock-digest.ts";

test("the lock digest is over sorted names, whatever order they arrive in", () => {
  const expected = createHash("sha256").update('{"a":"1","b":"2"}').digest("hex");
  assert.equal(lockDigest({ b: { hash: "2" }, a: { hash: "1" } }), expected);
});

test("a stored tile list is counted", () => {
  const tile = { id: "x", name: "x", findings: 0, note: null };
  const matrix = matrixOf([
    { ...tile, status: "PASSING" },
    { ...tile, status: "FAILING" },
    { ...tile, status: "RUNTIME_ONLY" },
  ]);
  assert.deepEqual(
    [matrix.passing, matrix.warnings, matrix.failing, matrix.runtime_only],
    [1, 0, 1, 1],
  );
});
