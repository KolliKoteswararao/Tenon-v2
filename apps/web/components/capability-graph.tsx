"use client";

import {
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { useEffect, useState } from "react";

export interface SchematicData extends Record<string, unknown> {
  title: string;
  detail: string;
  led: "idle" | "clean" | "tainted" | "block";
  vertical: boolean;
}

export type SchematicNode = Node<SchematicData, "schematic">;

const LED = {
  idle: "bg-muted",
  clean: "bg-clean",
  tainted: "bg-tainted",
  block: "bg-block",
};

const SIDES = { left: Position.Left, right: Position.Right, top: Position.Top, bottom: Position.Bottom };
export const NODE_WIDTH = 180;

/** A hairline card with a status light, with a handle on every side. */
function Schematic({ data }: NodeProps<SchematicNode>) {
  return (
    <div
      style={{ width: data.vertical ? 150 : NODE_WIDTH }}
      className="rounded-sm border border-line-strong bg-surface px-2.5 py-2 text-ink"
    >
      {Object.entries(SIDES).map(([id, position]) => (
        <span key={id}>
          <Handle id={`in-${id}`} type="target" position={position} />
          <Handle id={`out-${id}`} type="source" position={position} />
        </span>
      ))}
      <p className="flex items-center gap-2">
        <span aria-hidden="true" className={`size-1.5 shrink-0 rounded-full ${LED[data.led]}`} />
        <span className="min-w-0 truncate font-mono text-xs" title={data.title}>
          {data.title}
        </span>
      </p>
      <p className="mt-0.5 truncate text-[10px] text-muted" title={data.detail}>
        {data.detail}
      </p>
    </div>
  );
}

const nodeTypes = { schematic: Schematic };

export function useNarrow(): boolean {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    const query = matchMedia("(max-width: 639px)");
    const update = () => setNarrow(query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  return narrow;
}

/** A fixed schematic: it fits itself and never traps the page's scrolling. */
export function Flow({
  nodes,
  edges,
  height,
  label,
}: {
  nodes: SchematicNode[];
  edges: Edge[];
  height: number;
  label: string;
}) {
  return (
    <div
      role="img"
      aria-label={label}
      style={{ height }}
      className="min-w-0 overflow-hidden rounded-md border border-line bg-paper"
    >
      <ReactFlow
        key={`${nodes.length}-${nodes[0]?.data.vertical}`}
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.08, maxZoom: 1 }}
        minZoom={0.2}
        nodesDraggable={false}
        nodesConnectable={false}
        elementsSelectable={false}
        panOnDrag={false}
        zoomOnScroll={false}
        zoomOnPinch={false}
        zoomOnDoubleClick={false}
        preventScrolling={false}
      />
    </div>
  );
}
