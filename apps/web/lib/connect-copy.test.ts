import assert from "node:assert/strict";
import { test } from "node:test";
import { accessHint, privateNote, publicOnly, scanFailure, workerStatus } from "./connect-copy.ts";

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

const failed = (code: string, message: string, resetEpochS: number | null = null) => ({
  code,
  message,
  resetEpochS,
});
const visitor = { name: "octo/hello", ref: undefined, hosted: true, onlyPublic: true };
const operator = { name: "octo/hello", ref: undefined, hosted: false, onlyPublic: false };

test("a hosted scan failure never mentions the operator's token", () => {
  const raw = "it does not exist, or it is private and GITHUB_TOKEN cannot read it";
  for (const [error, said] of [
    [failed("github_not_found", raw), /^GitHub has no public repository called octo\/hello\.$/],
    [
      failed("github_rate_limited", "Set GITHUB_TOKEN.", 1_800_000_000),
      /^The shared GitHub limit is used up\. It resets at .+\.$/,
    ],
    [
      failed("github_rate_limited", "Set GITHUB_TOKEN."),
      /^The shared GitHub limit is used up\. Try again later\.$/,
    ],
    [
      failed("github_bad_token", "Bad credentials"),
      /^The scanner can’t reach GitHub right now\. Try again later\.$/,
    ],
    [
      failed("github_forbidden", "Resource not accessible by personal access token"),
      /^GitHub refused to show octo\/hello\.$/,
    ],
  ] as const) {
    const shown = scanFailure(error, visitor);
    assert.match(shown.message, said);
    assert.doesNotMatch(`${shown.message} ${shown.hint ?? ""}`, /token/i);
  }
});

test("a hosted 404 on a branch does not say the repository is missing", () => {
  const shown = scanFailure(failed("github_not_found", ""), { ...visitor, ref: "nope" });
  assert.equal(
    shown.message,
    "GitHub has no public repository called octo/hello, or it has no branch or tag called nope.",
  );
});

test("a local scan failure keeps the worker's words and the token advice", () => {
  const shown = scanFailure(failed("github_bad_token", "GitHub refused (401)"), operator);
  assert.equal(shown.message, "GitHub refused (401)");
  assert.match(shown.hint!, /Replace it and restart tenon-worker/);
});

test("any other failure is passed on as the worker worded it", () => {
  assert.deepEqual(scanFailure(failed("scan_timeout", "the scan took too long"), visitor), {
    message: "the scan took too long",
    hint: null,
  });
});

test("a hosted worker without a token says nothing about tokens", () => {
  assert.doesNotMatch(workerStatus(none, true), /token/i);
});
