import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { demo, SESSION, START, type DemoEvent } from "../../lib/undo-demo.ts";

register("../../scripts/tsx-hooks.mjs", import.meta.url);

const { HeroPitch } = await import("./hero-pitch.tsx");
const { HowItWorks } = await import("./how-it-works.tsx");
const { UndoDemoView } = await import("./undo-demo.tsx");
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
  assert.match(text(html), /Security guardrails and deterministic undo for MCP agents\./);
  assert.equal(count(html, /<li/g), 4);
  for (const fact of [
    "Apache-2.0",
    "MCP 2026-07-28 & 2025",
    "Deterministic Rust (no LLM)",
    "100% Local Runtime",
  ]) {
    assert.ok(text(html).includes(fact), fact);
  }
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
  // The default mode stops nothing, and the page has to say so.
  assert.match(words, /audit/);
  assert.match(words, /--mode enforce/);
});

test("the quickstart is three commands, and says what routes calls through the proxy", () => {
  const html = renderToStaticMarkup(createElement(HowItWorks));
  const snippet = /<pre class="shiki">(.*?)<\/pre>/s.exec(html)?.[1] ?? "";
  assert.deepEqual(
    snippet.split("\n").map((line) => line.split("#")[0]!.trim()),
    ["tenon scan .", "tenon lock", "tenon undo --last 1"],
  );
  assert.match(text(html), /tenon wrap/);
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
    view("undo", "undo"),
  ].join("");
  assert.doesNotMatch(everything, /127\.0\.0\.1|8789|\/api\//);
});
