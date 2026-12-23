import assert from "node:assert/strict";
import { test } from "node:test";
import { inventory } from "./inventory.ts";

test("wrapped and direct servers are told apart", () => {
  const found = inventory(
    {
      mcpServers: {
        files: { command: "C:\\bin\\tenon.exe", args: ["proxy", "--server", "files", "--", "npx", "x"] },
        remote: { command: "tenon", args: ["proxy"], tenonUpstream: { url: "https://a.test/mcp" } },
        shell: { command: "/usr/bin/node", args: ["server.js"] },
        lookalike: { command: "tenon", args: ["scan"] },
      },
    },
    "test",
  );
  assert.deepEqual(
    found.map((s) => [s.name, s.wrapped, s.target]),
    [
      ["files", true, "npx"],
      ["remote", true, "https://a.test"],
      ["shell", false, "node"],
      ["lookalike", false, "tenon"],
    ],
  );
});

test("no argument, environment value, header or URL credential leaves", () => {
  const found = inventory(
    {
      projects: {
        "/p": {
          mcpServers: {
            db: { command: "uvx", args: ["postgres://u:hunter2@db/x"], env: { KEY: "hunter2" } },
            api: {
              url: "https://u:hunter2@api.test/mcp?key=hunter2",
              headers: { Authorization: "hunter2" },
            },
          },
        },
      },
    },
    "test",
  );
  assert.equal(found.length, 2);
  assert.ok(!JSON.stringify(found).includes("hunter2"));
});

test("anything that is not a config yields nothing", () => {
  for (const value of [null, 1, "x", [], {}, { mcpServers: [1] }]) {
    assert.deepEqual(inventory(value, "t"), []);
  }
});
