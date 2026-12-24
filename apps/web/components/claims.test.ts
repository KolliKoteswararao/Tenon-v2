// What the site claims, and where it sends a reader, in a local build.
import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { LINKS, REPO } from "../lib/nav.ts";
import { SCENARIOS } from "../lib/scenarios.ts";
import type { Finding, Matrix } from "../lib/types.ts";

delete process.env.NEXT_PUBLIC_TENON_MODE;
register("../scripts/tsx-hooks.mjs", import.meta.url);

const { inShell, text, createElement } = await import("./test-shell.ts");

test("the source repository is in the navigation and the footer", async () => {
  assert.equal(REPO, "https://github.com/KolliKoteswararao/Tenon-v2");
  assert.deepEqual(LINKS.at(-1), { href: REPO, label: "GitHub" });
  const { SiteFooter } = await import("./footer.tsx");
  assert.ok(inShell(createElement(SiteFooter)).includes(`href="${REPO}"`));
});

test("a finding says Tenon acts only in enforce mode", async () => {
  const { FindingCard } = await import("./finding-card.tsx");
  const finding: Finding = {
    rule_id: "R1",
    title: "Title",
    severity: "high",
    owasp_ids: [],
    file_path: "a.ts",
    line: 1,
    column: 1,
    snippet: "x",
    unified_diff: null,
    human_summary_json: { what_happened: "a", at_stake: "b", how_tenon_stops: "c" },
    exploit_chain_json: [],
  };
  const words = text(inShell(createElement(FindingCard, { finding })));
  assert.match(words, /With Tenon in enforce mode/);
  assert.doesNotMatch(words, /How Tenon stops it/);
});

test("a tile with nothing found says so, not that it passed", async () => {
  const { OwaspMatrix } = await import("./dossier/owasp-matrix.tsx");
  const matrix: Matrix = {
    tiles: [{ id: "M1", name: "Name", status: "PASSING", findings: 0, note: null }],
    passing: 1,
    warnings: 0,
    failing: 0,
    runtime_only: 0,
  };
  const words = text(inShell(createElement(OwaspMatrix, { matrix })));
  assert.match(words, /No findings/);
  assert.doesNotMatch(words, /Passing/);
});

test("the demo trust page calls itself a demo", async () => {
  const { TrustView } = await import("./trust/trust-view.tsx");
  const page = {
    name: "Tenon Security (demo)",
    description: "",
    demo: true,
    attestation: {
      attested_at_ms: 0,
      scope: "",
      client_id: "",
      server_public_key: "k",
      server_kid: "",
      session_id: "s",
      steps: [],
    },
    attestationNote: null,
    scorecards: [],
    locks: [],
    problems: [],
  };
  const words = text(inShell(createElement(TrustView, { page })));
  assert.match(words, /Demo Trust Center/);
  assert.doesNotMatch(words, /Verified/);
});

test("the rug pull answer does not promise a reset in every mode", () => {
  const stops = SCENARIOS.find((s) => s.id === "rug_pull")!.stops;
  assert.equal(
    stops,
    "In enforce mode the proxy blocks any tool that changed since you approved it. In strict mode, as here, it resets the session.",
  );
});

test("the plug-in card says what Cursor needs", async () => {
  const { Blueprint } = await import("./blueprint/blueprint.tsx");
  const words = text(inShell(createElement(Blueprint)));
  assert.match(words, /It reads \.mcp\.json by default; for Cursor, pass --config \.cursor\/mcp\.json/);
  assert.doesNotMatch(words, /need no other change/);
});

test("the home page explains plugging in before it shows attacks", async () => {
  const { default: Home } = await import("../app/page.tsx");
  const sections = (Home() as { props: { children: { type: { name: string } }[] } }).props.children;
  assert.deepEqual(
    sections.map((section) => section.type.name),
    ["Hero", "HowItWorks", "UndoSection", "Blueprint", "Visualizer", "Faq"],
  );
});

test("a local build keeps what only it can do", async () => {
  const { ConfigInput } = await import("./config-analyzer.tsx");
  const { Alerts } = await import("./dashboard/alerts.tsx");
  const { Dashboard } = await import("./dashboard/dashboard.tsx");
  const { TopBar } = await import("./top-bar.tsx");
  const { Hero } = await import("./hero.tsx");
  const state = { text: "", edit: () => {}, audit: null, error: null, busy: false, run: async () => {} };
  assert.match(
    text(inShell(createElement(ConfigInput, { state }))),
    /Sent to your worker only\. Nothing is stored\./,
  );
  assert.match(inShell(createElement(Alerts)), /Send test alert/);
  assert.match(inShell(createElement(Dashboard)), /dashboard-tab-keys/);
  assert.match(text(inShell(createElement(TopBar))), /personal access token/);
  assert.doesNotMatch(text(inShell(createElement(Hero))), /listed in the Directory/);
});
