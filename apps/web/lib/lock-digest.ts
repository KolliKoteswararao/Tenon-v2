// Recomputing what a published lockfile claims about itself. Server only.

import { createHash } from "node:crypto";
import type { Matrix, Tile } from "./types.ts";

/** The same digest `tenon` computes: canonical JSON of tool name to tool hash. */
export function lockDigest(tools: Record<string, { hash: string }>): string {
  const sorted = Object.keys(tools)
    .sort()
    .map((name) => `${JSON.stringify(name)}:${JSON.stringify(tools[name]!.hash)}`);
  return createHash("sha256").update(`{${sorted.join(",")}}`).digest("hex");
}

export function matrixOf(tiles: Tile[]): Matrix {
  const count = (status: Tile["status"]) => tiles.filter((t) => t.status === status).length;
  return {
    tiles,
    passing: count("PASSING"),
    warnings: count("WARNING"),
    failing: count("FAILING"),
    runtime_only: count("RUNTIME_ONLY"),
  };
}
