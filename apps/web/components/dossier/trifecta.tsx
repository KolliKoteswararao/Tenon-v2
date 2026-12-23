"use client";

import type { Edge } from "@xyflow/react";
import type { Graph, GraphNode } from "@/lib/types";
import { Flow, NODE_WIDTH, useNarrow, type SchematicData, type SchematicNode } from "../capability-graph";

const MAX_ACTORS = 24;
const SINK = "cap:external_sink";
const INPUTS = ["cap:private_data", "cap:untrusted_input"];
const LEGS = [...INPUTS, SINK];
const DETAIL: Record<string, string> = {
  "cap:private_data": "Files, databases, secrets",
  "cap:untrusted_input": "Text an attacker can write",
  "cap:external_sink": "Sends data out",
};

/**
 * Left to right: tools that read, what they reach, the agent, the way out, and
 * the tools that provide it. On a narrow screen the same order runs downward.
 */
function layout(graph: Graph, vertical: boolean) {
  const actors = graph.nodes.filter((n) => n.kind === "tool" || n.kind === "server");
  const linked = actors.filter((a) => graph.edges.some((e) => e.from === a.id));
  const shown = linked.slice(0, MAX_ACTORS);
  const onlyOut = (a: GraphNode) => graph.edges.filter((e) => e.from === a.id).every((e) => e.to === SINK);
  const sources = shown.filter((a) => !onlyOut(a));
  const senders = shown.filter(onlyOut);
  const inputs = INPUTS.filter((id) => graph.nodes.some((n) => n.id === id));
  const rest = ["agent", SINK].filter((id) => graph.nodes.some((n) => n.id === id));

  const at = new Map<string, { x: number; y: number }>();
  if (vertical) {
    let y = 0;
    const rows = (ids: string[]) => {
      ids.forEach((id, i) => {
        const alone = ids.length % 2 === 1 && i === ids.length - 1;
        at.set(id, { x: alone ? 85 : (i % 2) * 170, y: y + Math.floor(i / 2) * 62 });
      });
      if (ids.length) y += Math.ceil(ids.length / 2) * 62 + 46;
    };
    rows(sources.map((a) => a.id));
    rows(inputs);
    for (const id of rest) rows([id]);
    rows(senders.map((a) => a.id));
  } else {
    const gap = NODE_WIDTH + 70;
    const tallest = Math.max(sources.length, senders.length, 2);
    const column = (ids: string[], x: number, spacing: number) => {
      const top = (tallest * 64 - ids.length * spacing) / 2;
      ids.forEach((id, i) => at.set(id, { x, y: top + i * spacing }));
    };
    column(sources.map((a) => a.id), 0, 64);
    column(inputs, gap, 100);
    rest.forEach((id, i) => column([id], gap * (2 + i), 100));
    column(senders.map((a) => a.id), gap * (2 + rest.length), 64);
  }

  const data = (node: GraphNode): SchematicData => {
    if (node.kind === "capability") {
      const led = node.id === SINK && graph.trifecta ? "block" : "tainted";
      return { title: node.label, detail: DETAIL[node.id] ?? "", led, vertical };
    }
    if (node.kind === "agent") {
      return { title: "Agent", detail: "Holds all three at once", led: "block", vertical };
    }
    const file = node.file ? `${node.file}:${node.line}` : node.kind;
    return { title: node.label, detail: file, led: "idle", vertical };
  };

  const nodes: SchematicNode[] = graph.nodes
    .filter((n) => at.has(n.id))
    .map((n) => ({ id: n.id, type: "schematic", position: at.get(n.id)!, data: data(n) }));

  const edges: Edge[] = graph.edges
    .filter((e) => at.has(e.from) && at.has(e.to))
    .map((e) => {
      const from = at.get(e.from)!;
      const to = at.get(e.to)!;
      const sides = vertical
        ? from.y < to.y
          ? ["bottom", "top"]
          : ["top", "bottom"]
        : from.x < to.x
          ? ["right", "left"]
          : ["left", "right"];
      const exfiltration = graph.trifecta && e.from === "agent";
      return {
        id: `${e.from}>${e.to}`,
        source: e.from,
        target: e.to,
        sourceHandle: `out-${sides[0]}`,
        targetHandle: `in-${sides[1]}`,
        type: "smoothstep",
        animated: e.from === "agent" || e.to === "agent",
        style: exfiltration ? { stroke: "var(--block)", strokeWidth: 1.5 } : undefined,
      };
    });

  const bottom = Math.max(0, ...nodes.map((n) => n.position.y)) + 70;
  return { nodes, edges, bottom, hidden: linked.length - shown.length };
}

export function Trifecta({ graph }: { graph: Graph }) {
  const narrow = useNarrow();
  const present = LEGS.filter((id) => graph.nodes.some((n) => n.id === id));
  if (present.length === 0) {
    return (
      <p className="rounded-md border border-line bg-surface p-4 text-sm">
        No capability graph: no tool or server here reads private data, takes untrusted input or
        sends data out.
      </p>
    );
  }
  const { nodes, edges, bottom, hidden } = layout(graph, narrow);
  const names = present.map((id) => graph.nodes.find((n) => n.id === id)?.label).join(", ");
  return (
    <div className="space-y-3">
      <p className={`max-w-prose text-sm ${graph.trifecta ? "text-block-text" : "text-clean"}`}>
        {graph.trifecta
          ? "Lethal trifecta: one agent can read private data, take in an attacker's text and send data out. A single injected instruction can exfiltrate."
          : `No lethal trifecta: ${present.length} of 3 legs present (${names}).`}
      </p>
      <Flow
        nodes={nodes}
        edges={edges}
        height={narrow ? Math.min(720, Math.max(360, bottom)) : Math.min(640, Math.max(340, bottom + 80))}
        label={`Capability graph: ${nodes.map((n) => n.data.title).join(", ")}`}
      />
      {hidden > 0 && (
        <p className="text-xs text-muted">{hidden} more tools take part and are not drawn.</p>
      )}
    </div>
  );
}
