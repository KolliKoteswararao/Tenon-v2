// The rows of `GET /v1/scans` and how the directory narrows them.

export interface ScanRow {
  owner: string;
  repo: string;
  source: "github" | "fixture";
  scanned_at_ms: number;
  grade: string;
  score: number;
  trifecta: boolean;
  partial: boolean;
  files_scanned: number;
  total_repo_files: number;
  findings: number;
  critical: number;
  high: number;
}

export interface Filter {
  query: string;
  /** A grade letter, `A` covering `A+`; empty means any. */
  grade: string;
  source: "" | ScanRow["source"];
  trifecta: boolean;
  completeOnly: boolean;
}

export const NO_FILTER: Filter = {
  query: "",
  grade: "",
  source: "",
  trifecta: false,
  completeOnly: false,
};

export type Sort = "recent" | "score-high" | "score-low";

export function narrow(rows: ScanRow[], filter: Filter, sort: Sort): ScanRow[] {
  const query = filter.query.trim().toLowerCase();
  const kept = rows.filter(
    (row) =>
      `${row.owner}/${row.repo}`.toLowerCase().includes(query) &&
      (!filter.grade || row.grade.startsWith(filter.grade)) &&
      (!filter.source || row.source === filter.source) &&
      (!filter.trifecta || row.trifecta) &&
      (!filter.completeOnly || !row.partial),
  );
  return kept.sort((a, b) =>
    sort === "recent"
      ? b.scanned_at_ms - a.scanned_at_ms
      : sort === "score-high"
        ? b.score - a.score
        : a.score - b.score,
  );
}
