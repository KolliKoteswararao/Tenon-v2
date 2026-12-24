import assert from "node:assert/strict";
import { test } from "node:test";
import { accessHint, privateNote, publicOnly, workerStatus } from "./connect-copy.ts";

const token = { github_token: true, public_only: false };
const narrow = { github_token: true, public_only: true };
const none = { github_token: false, public_only: false };

/** Words that promise a private repository can be scanned by this worker. */
const PROMISE = /will scan|requires GITHUB_TOKEN|needs GITHUB_TOKEN/;

test("a local worker with a token says private repositories will scan", () => {
  assert.match(workerStatus(token, false), /Private repositories it can read will scan/);
  assert.match(privateNote(publicOnly(token, false)), /requires GITHUB_TOKEN/);
});

test("public-only and hosted never promise private repositories", () => {
  for (const [health, hosted] of [
    [narrow, false],
    [narrow, true],
    [token, true],
    [none, true],
    [null, true],
  ] as const) {
    assert.equal(publicOnly(health, hosted), true);
    assert.doesNotMatch(privateNote(publicOnly(health, hosted)), PROMISE);
    if (health) {
      assert.doesNotMatch(workerStatus(health, hosted), PROMISE);
      assert.match(workerStatus(health, hosted), /public repositories only/);
    }
  }
});

test("a worker without a token keeps saying what the limit is", () => {
  assert.match(workerStatus(none, false), /no GITHUB_TOKEN.*60 GitHub requests an hour/);
});

test("an older worker that does not say is read as before", () => {
  assert.match(workerStatus({ github_token: true }, false), /will scan/);
  assert.equal(publicOnly({ github_token: true }, false), false);
  assert.equal(publicOnly(null, false), false);
});

test("the scan page suggests a token only where one would help", () => {
  assert.match(accessHint("github_not_found", false), /set GITHUB_TOKEN/);
  assert.match(accessHint("github_forbidden", false), /need a token with access/);
  for (const code of ["github_not_found", "github_forbidden"] as const) {
    const hint = accessHint(code, true);
    assert.doesNotMatch(hint, /token/i);
    assert.match(hint, /only scans public repositories/);
    assert.match(hint, /run tenon scan \./);
  }
});
