import type { ScenarioId } from "./types";

/** The human story of each attack. The wire proof comes live from the worker. */
export interface ScenarioCopy {
  id: ScenarioId;
  label: string;
  happened: string;
  stake: string;
  stops: string;
}

export const SCENARIOS: readonly ScenarioCopy[] = [
  {
    id: "rug_pull",
    label: "Post-scan rug pull",
    happened:
      "A server you approved yesterday quietly changed the description of one of its tools.",
    stake:
      "The model treats tool descriptions as instructions, so one edited sentence can redirect what it does with your files.",
    stops:
      "In enforce mode the proxy blocks any tool that changed since you approved it. In strict mode, as here, it resets the session.",
  },
  {
    id: "poisoned_issue",
    label: "Poisoned GitHub issue, then a write to ~/.bashrc",
    happened:
      "Claude read a GitHub issue that contained orders written by a stranger, and tried to follow them.",
    stake: "A line added to your shell profile runs every time you open a terminal.",
    stops:
      "Reading outside text marks the session TAINTED. From then on, writes to sensitive paths are refused on your laptop.",
  },
  {
    id: "rogue_client",
    label: "Rogue client bypassing the proxy",
    happened: "A compromised machine called the database server directly, skipping the proxy.",
    stake: "Every user record is one unauthenticated request away.",
    stops:
      "The shield accepts only signed requests from registered keys inside a session it issued itself.",
  },
  {
    id: "fake_read_only_sql",
    label: "Fake read-only SQL",
    happened: "A query that ends in SELECT hides a DELETE inside a common table expression.",
    stake: "A tool promised to be read-only empties the users table.",
    stops:
      "The shield parses the whole statement and refuses any part of it that changes data.",
  },
];
