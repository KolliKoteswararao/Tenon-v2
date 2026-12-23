import assert from "node:assert/strict";
import test from "node:test";
import { badgeValue } from "./badge.ts";

const scan = {
  grade: "A+",
  score: 100,
  partial: false,
  scanned_at: "2026-12-23T10:11:12Z",
  findings: [] as { severity: string }[],
};

test("a clean scan reports what was done, not a certificate", () => {
  assert.equal(badgeValue(scan).value, "Static · 0 findings · 2026-12-23");
  assert.equal(badgeValue({ ...scan, findings: [{ severity: "info" }] }).value, badgeValue(scan).value);
});

test("a partial scan says so and is not green", () => {
  const partial = badgeValue({ ...scan, partial: true });
  assert.equal(partial.value, "Static · 0 findings · 2026-12-23 · partial");
  assert.notEqual(partial.color, badgeValue(scan).color);
});

test("a scan with findings keeps its grade, dated", () => {
  const found = badgeValue({ ...scan, grade: "F", score: 12, findings: [{ severity: "critical" }] });
  assert.equal(found.value, "F 12/100 · 2026-12-23");
});
