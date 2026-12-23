import assert from "node:assert/strict";
import { test } from "node:test";
import { parseGitHubRepo } from "./parse-github-repo.ts";

const parsed = (input: string) => {
  const result = parseGitHubRepo(input);
  assert.ok(result.ok, `${input}: ${result.ok ? "" : result.error}`);
  return result.value;
};

test("accepts every documented form", () => {
  for (const input of [
    "https://github.com/octo/hello-mcp",
    "http://www.github.com/octo/hello-mcp/",
    "github.com/octo/hello-mcp",
    "octo/hello-mcp.git",
    "https://github.com/octo/hello-mcp.git",
    "  octo/hello-mcp  ",
    "https://github.com/octo/hello-mcp?tab=readme#top",
    "git@github.com:octo/hello-mcp.git",
  ]) {
    assert.deepEqual(parsed(input), { owner: "octo", repo: "hello-mcp", ref: null, subpath: null });
  }
});

test("keeps the ref of a tree or blob URL", () => {
  assert.equal(parsed("https://github.com/octo/hello/tree/dev").ref, "dev");
  const deep = parsed("github.com/octo/hello/blob/v1.2.0/src/server.ts");
  assert.equal(deep.ref, "v1.2.0");
  assert.equal(deep.subpath, "src/server.ts");
});

test("a profile alone is refused with a clear message", () => {
  for (const input of ["octocat", "https://github.com/octocat", "github.com/octocat/", "@octocat"]) {
    const result = parseGitHubRepo(input);
    assert.ok(!result.ok);
    assert.match(result.error, /profile.*owner\/repo/);
  }
});

test("refuses anything that is not one GitHub repository", () => {
  for (const input of [
    "",
    "https://gitlab.com/octo/hello",
    "gitlab.com/octo",
    "https://github.com.evil.test/octo/hello",
    "https://token@github.com/octo/hello",
    "octo/..",
    "../etc",
    "octo/hel lo",
    "octo/hello/issues/3",
    "github.com/octo/hello/tree",
    "octo/hello/tree/../x",
    "file:///etc/passwd",
  ]) {
    assert.equal(parseGitHubRepo(input).ok, false, `accepted ${input}`);
  }
});
