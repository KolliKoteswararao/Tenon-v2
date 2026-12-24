import assert from "node:assert/strict";
import { test } from "node:test";
import { badgeSvg } from "./badge.ts";
import {
  badgeMarkdown,
  clientOnlyPolicy,
  composeYaml,
  setupScript,
  shieldToml,
  shieldWarnings,
  workflowYaml,
  SHIELD_DEFAULTS,
} from "./generators.ts";

test("the badge names the grade and escapes its text", () => {
  const svg = badgeSvg("A+ 100/100 <x>");
  assert.match(svg, /^<svg /);
  assert.match(svg, /aria-label="tenon: A\+ 100\/100 &lt;x&gt;"/);
  assert.ok(!svg.includes("<x>"));
});

test("shield.toml carries the form values", () => {
  const toml = shieldToml({ ...SHIELD_DEFAULTS, dialect: "mysql", mode: "audit", idleMinutes: 5 });
  assert.match(toml, /mode = "audit"/);
  assert.match(toml, /dialect = "mysql"/);
  assert.match(toml, /idle_timeout_secs = 300/);
  assert.match(toml, /# public_key = /);
});

test("a pasted client key is written as a real entry", () => {
  const key = "ab".repeat(32);
  const toml = shieldToml({ ...SHIELD_DEFAULTS, clientKey: key });
  assert.match(toml, new RegExp(`^public_key = "${key}"$`, "m"));
});

test("a quote in a field cannot break out of its TOML string", () => {
  const toml = shieldToml({ ...SHIELD_DEFAULTS, upstream: 'http://a"\nmode = "audit' });
  assert.equal(toml.match(/^mode = /gm)?.length, 1);
});

test("an upstream on loopback is flagged, since a container cannot reach it", () => {
  assert.ok(shieldWarnings(SHIELD_DEFAULTS).some((w) => w.includes("host.docker.internal")));
});

test("the other files are consistent with the form", () => {
  assert.match(composeYaml("https://example.com/tenon.git"), /example\.com\/tenon\.git/);
  assert.match(setupScript(SHIELD_DEFAULTS), /tenon keygen --out \.tenon\/shield\.key/);
  assert.match(clientOnlyPolicy("enforce"), /mode = "enforce"/);
  assert.match(workflowYaml("https://example.com/tenon.git"), /cargo install --locked --git https:\/\/example\.com\/tenon\.git tenon-cli/);
  assert.equal(
    badgeMarkdown("http://127.0.0.1:4311", "octo", "hello"),
    "[![Tenon grade](http://127.0.0.1:4311/api/badge/octo/hello)](http://127.0.0.1:4311/scan/octo/hello)",
  );
});

test("an emptied source field still yields files that build", () => {
  const git = "https://github.com/KolliKoteswararao/Tenon-v2.git";
  assert.ok(composeYaml("").includes(`context: "${git}"`));
  assert.ok(workflowYaml("  ").includes(`cargo install --locked --git ${git} tenon-cli`));
});
