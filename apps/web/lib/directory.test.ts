import assert from "node:assert/strict";
import { test } from "node:test";
import { narrow, NO_FILTER, type ScanRow } from "./directory.ts";

const row = (repo: string, over: Partial<ScanRow>): ScanRow => ({
  owner: "Octo",
  repo,
  source: "github",
  scanned_at_ms: 1,
  grade: "A+",
  score: 100,
  trifecta: false,
  partial: false,
  files_scanned: 1,
  total_repo_files: 1,
  findings: 0,
  critical: 0,
  high: 0,
  ...over,
});

const rows = [
  row("clean", { scanned_at_ms: 3 }),
  row("risky", { grade: "F", score: 10, trifecta: true, scanned_at_ms: 2 }),
  row("big", { grade: "A", score: 90, partial: true }),
];
const names = (r: ScanRow[]) => r.map((x) => x.repo);

test("filters combine and grade A includes A+", () => {
  assert.deepEqual(names(narrow(rows, { ...NO_FILTER, grade: "A" }, "recent")), ["clean", "big"]);
  assert.deepEqual(names(narrow(rows, { ...NO_FILTER, trifecta: true }, "recent")), ["risky"]);
  assert.deepEqual(
    names(narrow(rows, { ...NO_FILTER, completeOnly: true, query: "octo/CL" }, "recent")),
    ["clean"],
  );
});

test("sorting never reorders the input", () => {
  assert.deepEqual(names(narrow(rows, NO_FILTER, "score-low")), ["risky", "big", "clean"]);
  assert.deepEqual(names(rows), ["clean", "risky", "big"]);
});
