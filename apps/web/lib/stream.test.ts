import assert from "node:assert/strict";
import test from "node:test";
import { readWithStall } from "./stream.ts";

test("a silent stream is given up on", async () => {
  const silent = new ReadableStream<string>({}).getReader();
  await assert.rejects(readWithStall(silent, 20), /stalled/);
});

test("a chunk in time is returned", async () => {
  const stream = new ReadableStream<string>({
    start: (c) => c.enqueue("a"),
  }).getReader();
  assert.deepEqual(await readWithStall(stream, 1000), { done: false, value: "a" });
});

test("a dropped connection is described for a person", async () => {
  const dropped = new ReadableStream<string>({
    start: (c) => c.error(new TypeError("network error")),
  }).getReader();
  await assert.rejects(readWithStall(dropped, 1000), /dropped/);
});
