// What a visitor to the hosted site is shown. The mode is read when the app's
// modules load, so it is set before any of them is imported.
import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";

process.env.NEXT_PUBLIC_TENON_MODE = "hosted";
process.env.NEXT_PUBLIC_TENON_WORKER_URL = "https://worker.example.test";

register("../scripts/tsx-hooks.mjs", import.meta.url);

const { inShell, text, createElement } = await import("./test-shell.ts");
const { TopBar } = await import("./top-bar.tsx");
const { Hero } = await import("./hero.tsx");
const { ConfigInput } = await import("./config-analyzer.tsx");
const { Visualizer } = await import("./visualizer/visualizer.tsx");
const { Alerts } = await import("./dashboard/alerts.tsx");
const { Dashboard } = await import("./dashboard/dashboard.tsx");
const { ConnectHub } = await import("./connect/hub.tsx");
const { ScanView } = await import("./scan-view.tsx");

const REPO = "https://github.com/KolliKoteswararao/Tenon-v2";
const shell = () => inShell(createElement(TopBar));
const part = (html: string, tag: string) =>
  new RegExp(`<${tag}[ >].*?</${tag}>`, "s").exec(html)?.[0] ?? "";

test("the header offers the public repository list and the source", () => {
  const header = part(shell(), "header");
  assert.match(text(header), /List my repos/);
  assert.ok(header.includes(`href="${REPO}"`));
});

test("the GitHub dialog asks for a username and nothing secret", () => {
  const dialog = part(shell(), "dialog");
  const words = text(dialog);
  assert.match(words, /Public repositories only\. For private code, run tenon scan \. on your machine\./);
  assert.match(words, /GitHub username/);
  assert.doesNotMatch(words, /token|Supabase|\.env/i);
  assert.doesNotMatch(dialog, /type="password"/);
});

test("the scan box says results are published", () => {
  const words = text(inShell(createElement(Hero)));
  assert.match(words, /Results are public and listed in the Directory\./);
});

test("the config box says where the text goes", () => {
  const state = { text: "", edit: () => {}, audit: null, error: null, busy: false, run: async () => {} };
  const words = text(inShell(createElement(ConfigInput, { state })));
  assert.match(words, /Sent to Tenon’s scan server and not stored\. Remove secrets first\./);
});

test("the attack replay does not speak of the visitor's worker", () => {
  const words = text(inShell(createElement(Visualizer)));
  assert.match(words, /Watch four attacks get stopped/);
  assert.match(
    words,
    /Each one replays live, in enforce mode, through the same Rust state machine the proxy and shield use\./,
  );
  for (const label of ["On your laptop", "In front of your server", "Signed 3-way handshake"]) {
    assert.ok(words.includes(label), label);
  }
  assert.doesNotMatch(words, /your tenon-worker|\bV1\b|\bV3\b|Agent-TCP/);
});

test("test alerts are not offered from a public site", () => {
  const html = inShell(createElement(Alerts));
  assert.match(text(html), /Test alerts work only in the web app on your own machine\./);
  assert.doesNotMatch(html, /type="password"|Send test alert/);
});

test("the dashboard says whose machine it needs, and hides key management", () => {
  const html = inShell(createElement(Dashboard));
  assert.match(
    text(html),
    /This view runs on your own machine\. Here you can try the undo preview\./,
  );
  assert.doesNotMatch(html, /dashboard-tab-keys/);
  assert.match(html, /href="\/#install"[^>]*>Install the local proxy</);
});

test("the connectors already name the public source", () => {
  const html = inShell(createElement(ConnectHub));
  const words = text(html);
  assert.equal(html.split(`value="${REPO}.git"`).length - 1, 2, "GitHub and shield fields");
  assert.match(words, /Tenon source \(change only if you forked it\)/);
  assert.match(words, /Enter a GitHub username to list its public repositories\./);
  assert.doesNotMatch(words, /personal access token|your-org|git URL of your Tenon/i);
});

test("a sample report says it is a sample, in words a visitor knows", () => {
  const words = text(
    inShell(createElement(ScanView, { owner: "tenon-fixtures", repo: "poisoned-mcp" })),
  );
  assert.match(words, /A built-in sample, not a real project\./);
  assert.match(words, /Contacting the scanner/);
});
