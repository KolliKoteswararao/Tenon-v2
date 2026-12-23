// What a Trust Center page shows, from the built-in demo or from Supabase.
// Server only.

import { createClient } from "@supabase/supabase-js";
import { lockDigest, matrixOf } from "./lock-digest.ts";
import { fromWorker } from "./server-worker.ts";
import type { Matrix, ScanPayload, Tile } from "./types.ts";

export const DEMO_SLUG = "tenon-security";

export interface Attestation {
  attested_at_ms: number;
  scope: string;
  client_id: string;
  server_public_key: string;
  server_kid: string;
  session_id: string;
  steps: { phase: string; kid: string; signature: string }[];
}

export interface LockProof {
  server: string;
  lockHash: string;
  /** Recomputed by this page from the per-tool hashes. */
  computed: string;
  tools: [name: string, hash: string][];
  recordedAt: string | null;
}

export interface Scorecard {
  repository: string;
  link: string | null;
  grade: string | null;
  score: number | null;
  matrix: Matrix;
  scannedAt: string | null;
}

export interface TrustPage {
  name: string;
  description: string;
  demo: boolean;
  attestation: Attestation | null;
  attestationNote: string | null;
  scorecards: Scorecard[];
  locks: LockProof[];
  problems: string[];
}

function proof(
  server: string,
  lockHash: string,
  tools: Record<string, { hash: string }>,
  recordedAt: string | null,
): LockProof {
  return {
    server,
    lockHash: lockHash.replace(/^sha256:/, ""),
    computed: lockDigest(tools),
    tools: Object.entries(tools).map(([name, tool]) => [name, tool.hash]),
    recordedAt,
  };
}

async function demo(): Promise<TrustPage> {
  const [attestation, scan] = await Promise.all([
    fromWorker<Attestation & { lock: { tools: Record<string, { hash: string }> }; lock_hash: string }>(
      "/v1/attest/demo",
    ),
    fromWorker<ScanPayload>("/v1/scans/tenon-fixtures/hardened-mcp"),
  ]);
  return {
    name: "Tenon Security (demo)",
    description:
      "A demonstration organization. Its handshake and scorecard are produced by your local worker from the built-in hardened sample.",
    demo: true,
    attestation: attestation.ok ? attestation.value : null,
    attestationNote: null,
    scorecards: scan.ok
      ? [
          {
            repository: "tenon-fixtures/hardened-mcp",
            link: "/scan/tenon-fixtures/hardened-mcp",
            grade: scan.value.grade,
            score: scan.value.score,
            matrix: scan.value.owasp_matrix,
            scannedAt: null,
          },
        ]
      : [],
    locks: attestation.ok
      ? [
          proof(
            "hardened",
            attestation.value.lock_hash,
            attestation.value.lock.tools,
            new Date(attestation.value.attested_at_ms).toISOString(),
          ),
        ]
      : [],
    problems: [...new Set([attestation, scan].flatMap((r) => (r.ok ? [] : [r.error])))],
  };
}

interface RepositoryRow {
  owner: string;
  name: string;
  scans: {
    grade: string | null;
    score: number | null;
    owasp_matrix_json: Tile[];
    created_at: string;
  }[];
  mcp_lock_snapshots: {
    server_name: string;
    lock_hash: string;
    tools_json: Record<string, { hash: string }>;
    created_at: string;
  }[];
}

/** A published trust page, read as an anonymous visitor under row level security. */
async function published(slug: string, url: string, key: string): Promise<TrustPage | null> {
  const db = createClient(url, key, { auth: { persistSession: false } });
  const { data: center, error } = await db
    .from("trust_centers")
    .select("organization_id, display_name, description")
    .eq("slug", slug)
    .eq("published", true)
    .maybeSingle();
  if (error) throw new Error(`Supabase: ${error.message}`);
  if (!center) return null;

  const { data, error: failed } = await db
    .from("repositories")
    .select(
      "owner, name, scans(grade, score, owasp_matrix_json, created_at), mcp_lock_snapshots(server_name, lock_hash, tools_json, created_at)",
    )
    .eq("organization_id", center.organization_id)
    .eq("is_public", true)
    .eq("scans.status", "complete")
    .order("created_at", { referencedTable: "scans", ascending: false })
    .limit(1, { referencedTable: "scans" })
    .order("created_at", { referencedTable: "mcp_lock_snapshots", ascending: false });
  if (failed) throw new Error(`Supabase: ${failed.message}`);
  const repositories = data as unknown as RepositoryRow[];

  return {
    name: center.display_name,
    description: center.description ?? "",
    demo: false,
    attestation: null,
    attestationNote:
      "Live handshake sessions are visible to this organization's members only, so none is shown here.",
    scorecards: repositories.flatMap((repo) =>
      repo.scans.map((scan) => ({
        repository: `${repo.owner}/${repo.name}`,
        link: null,
        grade: scan.grade,
        score: scan.score,
        matrix: matrixOf(scan.owasp_matrix_json),
        scannedAt: scan.created_at,
      })),
    ),
    // The newest snapshot of each server.
    locks: repositories.flatMap((repo) =>
      [...new Map(repo.mcp_lock_snapshots.toReversed().map((s) => [s.server_name, s])).values()].map(
        (s) => proof(`${repo.name}: ${s.server_name}`, s.lock_hash, s.tools_json, s.created_at),
      ),
    ),
    problems: [],
  };
}

export type Found =
  | { kind: "page"; page: TrustPage }
  | { kind: "missing"; reason: string }
  | { kind: "error"; reason: string };

export async function findTrust(slug: string): Promise<Found> {
  if (slug === DEMO_SLUG) return { kind: "page", page: await demo() };
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  if (!url || !key) {
    return {
      kind: "missing",
      reason:
        "This installation has no Supabase project configured, so only the demo organization exists.",
    };
  }
  try {
    const page = await published(slug, url, key);
    return page
      ? { kind: "page", page }
      : { kind: "missing", reason: "No organization has published a trust page at this address." };
  } catch (cause) {
    return { kind: "error", reason: cause instanceof Error ? cause.message : String(cause) };
  }
}
