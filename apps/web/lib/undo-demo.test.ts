import assert from "node:assert/strict";
import { test } from "node:test";
import {
  command,
  demo,
  nextUndo,
  SESSION,
  standingOf,
  START,
  type DemoEvent,
  type DemoState,
} from "./undo-demo.ts";

const after = (...events: DemoEvent[]): DemoState => events.reduce(demo, START);
const standings = (state: DemoState) => SESSION.map((action) => standingOf(state, action));
const [auth, routes, deploy] = SESSION;

test("the session is three writes: one hand-edited since, one approved from a HOLD", () => {
  assert.equal(SESSION.length, 3);
  assert.deepEqual(
    SESSION.map((a) => [a.target, a.held, a.currentHash !== a.afterHash]),
    [
      ["src/auth.ts", false, false],
      ["config/routes.json", false, true],
      ["scripts/deploy.sh", true, false],
    ],
  );
  const receipts = SESSION.flatMap((a) => [a.receipt, a.undoReceipt]);
  assert.equal(new Set(receipts).size, receipts.length);
});

test("undo takes the newest call first", () => {
  assert.equal(nextUndo(START), deploy);
  const state = after("undo");
  assert.deepEqual(standings(state), ["Committed", "Committed", "Rolled back"]);
  assert.equal(nextUndo(state), routes);
});

test("a file edited since the agent wrote it is refused, and nothing changes", () => {
  const state = after("undo", "undo");
  assert.equal(state.conflict, routes!.receipt);
  assert.deepEqual(standings(state), ["Committed", "Conflict", "Rolled back"]);
  assert.deepEqual(state.undone, after("undo").undone);
  assert.equal(command(state), "tenon undo --force");
});

test("asking again without force is refused again", () => {
  assert.deepEqual(after("undo", "undo", "undo"), after("undo", "undo"));
});

test("force overwrites the edit and the walk carries on", () => {
  const forced = after("undo", "undo", "force");
  assert.equal(forced.conflict, null);
  assert.deepEqual(forced.undone.at(-1), { receipt: routes!.receipt, forced: true });
  assert.deepEqual(standings(forced), ["Committed", "Rolled back", "Rolled back"]);
  assert.equal(command(forced), "tenon undo");

  const done = demo(forced, "undo");
  assert.deepEqual(standings(done), ["Rolled back", "Rolled back", "Rolled back"]);
  assert.deepEqual(done.undone.at(-1), { receipt: auth!.receipt, forced: false });
  assert.equal(nextUndo(done), null);
  assert.deepEqual(demo(done, "undo"), done);
});

test("force does nothing when nothing was refused", () => {
  assert.deepEqual(after("force"), START);
  assert.deepEqual(after("undo", "force"), after("undo"));
});

test("reset replays from the start, from any point", () => {
  assert.deepEqual(after("undo", "undo", "reset"), START);
  assert.deepEqual(after("undo", "undo", "force", "undo", "reset"), START);
});
