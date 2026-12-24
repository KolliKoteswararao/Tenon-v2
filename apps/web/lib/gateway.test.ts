import assert from "node:assert/strict";
import { test } from "node:test";
import { EMPTY, explain, FEED_LIMIT, parseEvent, reduce, whyHeld, type GatewayEvent } from "./gateway.ts";

const base = { session_id: "s1", server: "files", timestamp_ms: 1 };
const hold: GatewayEvent = {
  ...base,
  type: "hold",
  request_id: "r1",
  tool: "write_file",
  reason: "write in a tainted session",
  diff: "+x",
  taint: "TAINTED",
};
const decision = (over: Partial<Extract<GatewayEvent, { type: "decision" }>>): GatewayEvent => ({
  ...base,
  type: "decision",
  tool: "read_file",
  decision: "ALLOW",
  reason: "",
  mode: "enforce",
  taint: "CLEAN",
  ...over,
});

test("junk and unknown frames are ignored", () => {
  for (const text of ["", "no", "null", "{}", '{"type":"other"}', '{"type":"hold"}']) {
    assert.equal(parseEvent(text), null, text);
  }
  assert.equal(parseEvent('{"type":"taint"}')?.type, "taint");
});

test("a replayed hold is one card, and resolving removes it", () => {
  const twice = reduce(reduce(EMPTY, hold), hold);
  assert.equal(twice.holds.length, 1);
  const done = reduce(twice, { type: "hold_resolved", request_id: "r1", outcome: "approved" });
  assert.equal(done.holds.length, 0);
});

test("taint is sticky, calls are counted and RST marks the session", () => {
  let state = reduce(EMPTY, decision({}));
  state = reduce(state, { ...base, type: "taint", taint: "TAINTED" });
  state = reduce(state, decision({ taint: "CLEAN", decision: "BLOCK" }));
  state = reduce(state, decision({ tool: null, decision: "RST" }));
  assert.deepEqual(
    [state.sessions[0]?.taint, state.sessions[0]?.calls, state.sessions[0]?.reset],
    ["TAINTED", 2, true],
  );
  assert.equal(state.feed[0]?.type, "decision");
});

test("the feed is capped with unique keys", () => {
  let state = EMPTY;
  for (let i = 0; i < FEED_LIMIT + 5; i++) state = reduce(state, decision({}));
  assert.equal(state.feed.length, FEED_LIMIT);
  assert.equal(new Set(state.feed.map((f) => f.key)).size, FEED_LIMIT);
});

test("audit mode is never described as an ordinary allow", () => {
  const state = reduce(EMPTY, decision({ reason: "audit, would block: x", mode: "audit" }));
  assert.match(explain(state.feed[0]!), /audit mode/);
});

test("changes to the undo log are counted, not listed", () => {
  const recourse = parseEvent('{"type":"recourse","session_id":"s1","status":"COMMITTED"}');
  const undone = parseEvent('{"type":"undo","items":[]}');
  assert.ok(recourse && undone);
  const state = reduce(reduce(EMPTY, recourse), undone);
  assert.equal(state.ledger, 2);
  assert.equal(state.feed.length, 0);
  assert.equal(state.sessions.length, 0);
});

test("a held call says why it waits, tainted or not", () => {
  assert.match(whyHeld({ ...hold, taint: "TAINTED" }), /an outsider could have written/);
  const clean = whyHeld({ ...hold, taint: "CLEAN", lane: "L3" });
  assert.match(clean, /cannot take this call back/);
  assert.doesNotMatch(clean, /outsider/);
});
