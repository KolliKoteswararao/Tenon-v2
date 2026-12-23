"use client";

import Link from "next/link";
import { useState } from "react";
import { narrow, NO_FILTER, type Filter, type ScanRow, type Sort } from "@/lib/directory";
import { input } from "../connect/field";

const tone = (grade: string) =>
  grade.startsWith("A")
    ? "border-clean text-clean"
    : grade === "B" || grade === "C"
      ? "border-tainted text-tainted"
      : "border-block text-block-text";

const select = "rounded border border-line-strong bg-paper px-2 py-2 text-sm";

export function DirectoryTable({ rows }: { rows: ScanRow[] }) {
  const [filter, setFilter] = useState<Filter>(NO_FILTER);
  const [sort, setSort] = useState<Sort>("recent");
  const shown = narrow(rows, filter, sort);
  const set = (change: Partial<Filter>) => setFilter((f) => ({ ...f, ...change }));
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <input
          type="search"
          aria-label="Search repositories"
          placeholder="Search owner/repo"
          className={`${input} sm:!w-64`}
          value={filter.query}
          onChange={(event) => set({ query: event.target.value })}
        />
        <select
          aria-label="Grade"
          className={select}
          value={filter.grade}
          onChange={(event) => set({ grade: event.target.value })}
        >
          <option value="">Any grade</option>
          {["A", "B", "C", "D", "F"].map((g) => (
            <option key={g} value={g}>
              Grade {g}
            </option>
          ))}
        </select>
        <select
          aria-label="Source"
          className={select}
          value={filter.source}
          onChange={(event) => set({ source: event.target.value as Filter["source"] })}
        >
          <option value="">All sources</option>
          <option value="github">GitHub scans</option>
          <option value="fixture">Built-in samples</option>
        </select>
        <select
          aria-label="Sort"
          className={select}
          value={sort}
          onChange={(event) => setSort(event.target.value as Sort)}
        >
          <option value="recent">Newest first</option>
          <option value="score-high">Highest score</option>
          <option value="score-low">Lowest score</option>
        </select>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={filter.trifecta}
            onChange={(event) => set({ trifecta: event.target.checked })}
          />
          Lethal Trifecta only
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={filter.completeOnly}
            onChange={(event) => set({ completeOnly: event.target.checked })}
          />
          Full scans only
        </label>
      </div>
      <p role="status" className="font-mono text-xs text-muted">
        {shown.length} of {rows.length}
      </p>
      {shown.length === 0 ? (
        <p className="text-sm text-muted">
          Nothing matches.{" "}
          <button type="button" className="underline" onClick={() => setFilter(NO_FILTER)}>
            Clear the filters
          </button>
        </p>
      ) : (
        <ul className="divide-y divide-line rounded-md border border-line bg-surface">
          {shown.map((row) => (
            <li key={`${row.owner}/${row.repo}`}>
              <Link
                href={`/scan/${encodeURIComponent(row.owner)}/${encodeURIComponent(row.repo)}`}
                className="grid min-w-0 grid-cols-[3rem_minmax(0,1fr)] items-center gap-x-4 gap-y-1 px-4 py-3 hover:bg-sunken md:grid-cols-[3rem_minmax(0,1fr)_5rem_16rem]"
              >
                <span
                  className={`grid size-10 place-items-center rounded-sm border-2 font-serif text-xl ${tone(row.grade)}`}
                >
                  {row.grade}
                </span>
                <span className="min-w-0">
                  <span className="block font-mono text-sm break-all">
                    {row.owner}/{row.repo}
                  </span>
                  <span className="text-xs text-muted">
                    {row.source === "fixture"
                      ? "Built-in sample"
                      : `Scanned ${new Date(row.scanned_at_ms).toISOString().slice(0, 10)}`}
                    {" · "}
                    {row.findings} findings
                    {row.critical + row.high > 0 && ` (${row.critical + row.high} critical or high)`}
                  </span>
                </span>
                <span className="col-start-2 font-mono text-sm md:col-start-auto">
                  {row.score}
                  <span className="text-muted">/100</span>
                </span>
                <span className="col-start-2 flex flex-wrap gap-1.5 text-xs md:col-start-auto md:justify-end">
                  {row.trifecta && (
                    <span className="rounded-sm border border-block px-1.5 text-block-text">
                      Lethal Trifecta
                    </span>
                  )}
                  {row.partial && (
                    <span className="rounded-sm border border-tainted px-1.5 text-tainted">
                      Partial {row.files_scanned}/{row.total_repo_files}
                    </span>
                  )}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
