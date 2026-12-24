import assert from "node:assert/strict";
import { test } from "node:test";
import { canUndo, describe, standing, verdict, type Entry } from "./history.ts";

const entry = (change: Partial<Entry>): Entry => ({
  receipt_id: "ab".repeat(32),
  timestamp_ms: 1,
  session_id: "s1",
  server: "files",
  tool: "write_file",
  lane: "L1",
  decision: "ALLOW",
  status: "COMMITTED",
  target: "notes.txt",
  reversible: true,
  ...change,
});

test("each entry has one standing", () => {
  assert.equal(standing(entry({})), "Reversible");
  assert.equal(standing(entry({ status: "ROLLED_BACK", reversible: false })), "Rolled Back");
  assert.equal(standing(entry({ status: "CONFLICT" })), "Conflict");
  assert.equal(standing(entry({ status: "PENDING" })), "Pending");
  assert.equal(standing(entry({ status: "FAILED", reversible: false })), "Failed");
  assert.equal(standing(entry({ status: null, decision: "BLOCK", reversible: false })), "Blocked");
  assert.equal(standing(entry({ status: null, decision: "HOLD", reversible: false })), "Held");
  assert.equal(standing(entry({ status: null, lane: "L0", reversible: false })), "Nothing to undo");
  assert.equal(standing(entry({ status: null, lane: "L3", reversible: false })), "Not reversible");
  // Older than the retention window: the snapshot is gone.
  assert.equal(standing(entry({ reversible: false })), "Not reversible");
});

test("undo is offered for committed and conflicted changes that still have a way back", () => {
  assert.ok(canUndo(entry({})));
  assert.ok(canUndo(entry({ status: "CONFLICT" })));
  assert.ok(!canUndo(entry({ status: "ROLLED_BACK" })));
  assert.ok(!canUndo(entry({ status: "PENDING" })));
  assert.ok(!canUndo(entry({ reversible: false })));
});

test("an entry is put into words", () => {
  assert.match(describe(entry({})), /write_file changed notes\.txt/);
  assert.match(describe(entry({ tool: "delete_file" })), /delete_file deleted notes\.txt/);
  assert.match(describe(entry({ lane: "L2", target: null, tool: "create_issue" })), /create_issue/);
  assert.match(describe(entry({ lane: "L2", target: null })), /inverse call/);
  assert.match(describe(entry({ status: null, decision: "BLOCK" })), /never reached the server/);
  assert.match(describe(entry({ status: null, lane: "L0", reversible: false })), /only read/);
});

const item = (outcome: string, detail = "") => ({
  outcome,
  detail,
  target: "notes.txt",
  expected_hash: "aaaa",
  current_hash: "bbbb",
});

test("an answer from undo is read as done, a conflict or a failure", () => {
  assert.deepEqual(verdict(200, { items: [item("rolled_back")] }), { kind: "done" });
  assert.deepEqual(verdict(200, { items: [item("already_rolled_back")] }), { kind: "done" });
  const conflict = verdict(409, { items: [item("conflict", "changed since")] });
  assert.ok(conflict.kind === "conflict" && conflict.items[0]?.current_hash === "bbbb");
  const failed = verdict(200, { items: [item("failed", "NOT done: no live connection")] });
  assert.ok(failed.kind === "failed" && failed.message.includes("NOT done"));
  const refused = verdict(503, { error: "undo is not enabled" });
  assert.ok(refused.kind === "failed" && refused.message === "undo is not enabled");
  assert.equal(verdict(200, { items: [] }).kind, "failed");
  assert.equal(verdict(500, null).kind, "failed");
});
