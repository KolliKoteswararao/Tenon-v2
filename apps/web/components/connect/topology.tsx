"use client";

import type { Edge } from "@xyflow/react";
import type { ConfigAudit } from "@/lib/types";
import { Flow, NODE_WIDTH, useNarrow, type SchematicNode } from "../capability-graph";

interface Pin {
  command?: string;
  args?: string[];
  url?: string;
}

function pins(audit: ConfigAudit): Record<string, Pin> {
  if (!audit.mcp_lock_json) return {};
  return (JSON.parse(audit.mcp_lock_json) as { servers?: Record<string, Pin> }).servers ?? {};
}

/** The wrapped setup: the MCP client, one gate, every configured server. */
export function Topology({ audit }: { audit: ConfigAudit }) {
  const vertical = useNarrow();
  const known = pins(audit);
  const names = audit.wrapped_servers;
  const middle = ((names.length - 1) * 70) / 2;
  const place = (column: number, row: number) =>
    vertical
      ? { x: 0, y: column < 2 ? column * 90 : 180 + row * 70 }
      : { x: column * (NODE_WIDTH + 90), y: column < 2 ? middle : row * 70 };

  const nodes: SchematicNode[] = [
    {
      id: "client",
      type: "schematic",
      position: place(0, 0),
      data: { title: "MCP client", detail: "Claude Code, Cursor, Windsurf", led: "idle", vertical },
    },
    {
      id: "proxy",
      type: "schematic",
      position: place(1, 0),
      data: { title: "tenon proxy", detail: "Pins, taints, sandboxes", led: "clean", vertical },
    },
    ...names.map((name, row): SchematicNode => {
      const pin = known[name];
      const detail = pin?.url ?? [pin?.command, ...(pin?.args ?? [])].filter(Boolean).join(" ");
      return {
        id: `server:${name}`,
        type: "schematic",
        position: place(2, row),
        data: {
          title: name,
          detail: detail || "server",
          led: pin?.url?.startsWith("http://") ? "block" : "idle",
          vertical,
        },
      };
    }),
  ];
  const [out, into] = vertical ? ["bottom", "top"] : ["right", "left"];
  const link = (source: string, target: string, sides = [out, into]): Edge => ({
    id: `${source}>${target}`,
    source,
    target,
    sourceHandle: `out-${sides[0]}`,
    targetHandle: `in-${sides[1]}`,
    type: "smoothstep",
    animated: true,
  });
  const edges = [
    link("client", "proxy"),
    ...names.map((name) => link("proxy", `server:${name}`)),
  ];
  return (
    <Flow
      nodes={nodes}
      edges={edges}
      height={
        vertical
          ? Math.min(640, 260 + names.length * 70)
          : Math.min(520, Math.max(220, names.length * 70 + 80))
      }
      label={`MCP client, through tenon proxy, to ${names.join(", ")}`}
    />
  );
}
