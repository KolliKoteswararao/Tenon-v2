import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { LINKS } from "../../lib/nav.ts";
import { demo, SESSION, START, type DemoEvent } from "../../lib/undo-demo.ts";

register("../../scripts/tsx-hooks.mjs", import.meta.url);

const { HeroPitch } = await import("./hero-pitch.tsx");
const { HowItWorks } = await import("./how-it-works.tsx");
const { UndoDemoView } = await import("./undo-demo.tsx");
const { UndoSection } = await import("./undo-section.tsx");
const { Faq } = await import("./faq.tsx");

/** The words a reader gets, without the tags. */
const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&#x27;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");
const count = (html: string, pattern: RegExp) => html.match(pattern)?.length ?? 0;

test("the hero states both halves and four facts", () => {
  const html = renderToStaticMarkup(createElement(HeroPitch));
  assert.match(text(html), /Deterministic undo and security guardrails for MCP agents\./);
  assert.equal(count(html, /<li/g), 4);
  for (const fact of [
    "Apache-2.0",
    "MCP 2026-07-28 & 2025",
    "Deterministic Rust (no LLM)",
    "Proxy runs on your machine",
  ]) {
    assert.ok(text(html).includes(fact), fact);
  }
});

test("the hero says who it is for and where to install", () => {
  const html = renderToStaticMarkup(createElement(HeroPitch));
  assert.match(
    text(html),
    /For developers whose AI agents use MCP \(Model Context Protocol\) tools\. Check a server’s public code here, free\. Then run Tenon on your machine: it copies a file before an MCP tool changes it, so one command puts it back\./,
  );
  assert.match(html, /<a href="#install"[^>]*>Install the local proxy<\/a>/);
});

test("how it works separates the hosted scan from four local steps", () => {
  const html = renderToStaticMarkup(createElement(HowItWorks));
  const words = text(html);
  assert.match(html, /id="how-it-works"/);
  assert.match(words, /Hosted static scan/);
  assert.match(words, /Local runtime proxy/);
  const steps = /<ol aria-label="Runtime pipeline".*?<\/ol>/s.exec(html)?.[0] ?? "";
  assert.equal(count(steps, /<li/g), 4);
  for (const title of ["Pin &amp; Guard", "Classify", "Snapshot &amp; Cap", "Conflict-Safe Undo"]) {
    assert.ok(steps.includes(title), title);
  }
  // The default mode stops nothing, and the page has to say so before the steps.
  const warned = html.indexOf("Out of the box Tenon only records and keeps copies.");
  assert.ok(warned > -1 && warned < html.indexOf('aria-label="Runtime pipeline"'));
  assert.match(words, /Blocking and approvals need enforce mode/);
  assert.match(words, /audit/);
  assert.match(words, /--mode enforce/);
  assert.match(words, /pauses until you approve it \( HOLD \)/);
  assert.match(words, /after the agent has read outside text \(tainted\)/);
  // The preview has its own section; showing it here too would repeat it.
  assert.doesNotMatch(words, /Interactive preview/);
});

test("undo has its own section, and the nav link lands on it", () => {
  const html = renderToStaticMarkup(createElement(UndoSection));
  const link = LINKS.find((l) => l.label === "Undo");
  assert.equal(link?.href, "/#undo");
  assert.match(html, /<section id="undo"/);
  assert.match(html, /<h2[^>]*>Conflict-safe Undo for agents<\/h2>/);
  const words = text(html);
  for (const term of ["What happened", "What’s at stake", "How Tenon undoes it"]) {
    assert.ok(words.includes(term), term);
  }
  assert.match(words, /Interactive preview/);
  // THREAT_MODEL.md makes no such promise: inverse calls are not atomic.
  assert.doesNotMatch(words, /ACID/);
});

test("the flow strip is the local path, with no Shield in it", () => {
  const html = renderToStaticMarkup(createElement(UndoSection));
  const strip = /<ol aria-label="A write through the proxy".*?<\/ol>/s.exec(html)?.[0] ?? "";
  assert.equal(count(strip, /<li/g), 3);
  const words = text(strip.replace(/<span aria-hidden="true".*?<\/span><\/span>/gs, ""));
  assert.equal(
    words.trim(),
    "agent call proxy saves a pre-write copy in .tenon/blobs (logged in SQLite) MCP server writes the file",
  );
  assert.match(text(html), /tenon undo puts that copy back, on your machine/);
});

test("undo says what it does not cover", () => {
  const html = renderToStaticMarkup(createElement(UndoSection));
  assert.match(
    text(html),
    /Edits made by your agent’s built-in editor or shell are not covered\./,
  );
});

test("the quickstart starts from nothing: install, wrap, lock, undo", () => {
  const html = renderToStaticMarkup(createElement(HowItWorks));
  const snippet = /<pre class="shiki">(.*?)<\/pre>/s.exec(html)?.[1] ?? "";
  assert.deepEqual(
    snippet.split("\n").map((line) => line.split("#")[0]!.trim()),
    [
      "cargo install --locked --git https://github.com/KolliKoteswararao/Tenon-v2 tenon-cli",
      "tenon wrap",
      "tenon lock",
      "tenon undo",
    ],
  );
  assert.match(html, /id="install"/);
  assert.match(text(html), /Needs Rust 1\.89\+ and a C toolchain/);
  assert.doesNotMatch(text(html), /from a clone/);
});

const view = (...events: DemoEvent[]) =>
  renderToStaticMarkup(
    createElement(UndoDemoView, { state: events.reduce(demo, START), send: () => {} }),
  );

test("the preview opens labelled, with three committed calls", () => {
  const html = view();
  assert.match(text(html), /Interactive preview/);
  assert.equal(count(html, /<li/g), 3);
  assert.equal(count(html, />Committed</g), 3);
  assert.match(html, />Undo last</);
  assert.match(html, />Reset demo</);
  assert.doesNotMatch(html, /Force undo/);
});

test("a rolled back call shows its undo receipt", () => {
  const html = view("undo");
  assert.equal(count(html, />Rolled back</g), 1);
  assert.ok(text(html).includes(SESSION[2]!.undoReceipt));
  assert.ok(!text(html).includes(SESSION[1]!.undoReceipt));
});

test("a clean rollback shows the hash that matched, a forced one does not", () => {
  const matched = (html: string) =>
    [...text(html).matchAll(/SHA-256 matched ([0-9a-f]+)/g)].map((m) => m[1]);
  const [auth, , deploy] = SESSION;
  assert.deepEqual(matched(view()), []);
  assert.deepEqual(matched(view("undo")), [deploy!.afterHash]);
  assert.deepEqual(matched(view("undo", "undo", "force")), [deploy!.afterHash]);
  assert.deepEqual(matched(view("undo", "undo", "force", "undo")), [
    deploy!.afterHash,
    auth!.afterHash,
  ]);
});

test("a hand-edited file shows the SHA-256 conflict and offers force", () => {
  const html = view("undo", "undo");
  assert.match(html, /role="alert"/);
  assert.match(text(html), /Conflict detected \(SHA-256 mismatch\)/);
  assert.ok(text(html).includes(SESSION[1]!.afterHash));
  assert.ok(text(html).includes(SESSION[1]!.currentHash));
  assert.match(html, />Force undo</);
});

test("after forcing and finishing, nothing is left to undo", () => {
  const html = view("undo", "undo", "force", "undo");
  assert.equal(count(html, />Rolled back</g), 3);
  assert.doesNotMatch(html, /Force undo/);
  assert.match(text(html), /Nothing left to undo/);
});

test("the FAQ is seven native disclosures with the threat model linked", () => {
  const html = renderToStaticMarkup(createElement(Faq, { hosted: false }));
  assert.equal(count(html, /<details/g), 7);
  assert.equal(count(html, /<summary/g), 7);
  const questions = [...html.matchAll(/<h3[^>]*>(.*?)<\/h3>/gs)].map((m) => text(m[1]!).trim());
  assert.deepEqual(questions, [
    "What runs on this website vs. on my machine?",
    "How does tenon undo avoid wiping edits I made myself?",
    "How is Tenon different from an LLM guardrail?",
    "What happens if an agent reads a poisoned GitHub issue and tries to edit my files?",
    "Which MCP protocol versions are supported?",
    "What does Tenon not cover?",
    "Is Tenon free and open source?",
  ]);
  assert.match(
    html,
    /href="https:\/\/github\.com\/KolliKoteswararao\/Tenon-v2\/blob\/main\/THREAT_MODEL\.md"/,
  );
});

test("a hosted page never names the visitor's proxy", () => {
  const render = (hosted: boolean) => renderToStaticMarkup(createElement(Faq, { hosted }));
  assert.match(render(false), /127\.0\.0\.1:8789/);
  const everything = [
    render(true),
    renderToStaticMarkup(createElement(HowItWorks)),
    renderToStaticMarkup(createElement(HeroPitch)),
    renderToStaticMarkup(createElement(UndoSection)),
    view("undo", "undo"),
  ].join("");
  assert.doesNotMatch(everything, /127\.0\.0\.1|8789|\/api\//);
});
