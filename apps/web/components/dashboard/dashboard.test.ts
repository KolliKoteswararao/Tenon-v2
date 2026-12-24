import assert from "node:assert/strict";
import { register } from "node:module";
import { test } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

register("../../scripts/tsx-hooks.mjs", import.meta.url);

const { Dashboard } = await import("./dashboard.tsx");
const { History } = await import("./history.tsx");
const { Live } = await import("./live.tsx");
const { EMPTY } = await import("../../lib/gateway.ts");

const bridge = (link: "hosted" | "offline") => ({
  link,
  state: EMPTY,
  token: null,
  problem: null,
  submitToken: () => {},
});
const history = (link: "hosted" | "offline") =>
  renderToStaticMarkup(createElement(History, bridge(link)));
const live = (link: "hosted" | "offline") =>
  renderToStaticMarkup(createElement(Live, { ...bridge(link), onTryUndo: () => {} }));

test("the dashboard tab is named for undo", () => {
  const html = renderToStaticMarkup(createElement(Dashboard));
  const tab = /<button id="dashboard-tab-history"[^>]*>(.*?)<\/button>/s.exec(html)?.[1];
  assert.equal(tab, "Undo &amp; History");
});

test("hosted history keeps the local-only notice, then offers the preview", () => {
  const html = history("hosted");
  assert.match(html, /<h2[^>]*>Undo &amp; History<\/h2>/);
  const notice = html.indexOf("cannot see or undo what your agent changed");
  const preview = html.indexOf("Interactive preview");
  assert.ok(notice > -1 && preview > notice, "notice first, preview under it");
  assert.match(html, />Undo last</);
});

test("a local dashboard shows the real history, never the preview", () => {
  const html = history("offline");
  assert.match(html, /<h2[^>]*>Undo &amp; History<\/h2>/);
  assert.doesNotMatch(html, /Interactive preview/);
});

test("only the hosted Live Gateway points to the preview", () => {
  assert.match(live("hosted"), /<button[^>]*>Try the undo preview<\/button>/);
  assert.doesNotMatch(live("offline"), /undo preview/);
});
