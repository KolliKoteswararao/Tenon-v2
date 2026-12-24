"use client";

import {
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { useState } from "react";
import { Snippet } from "../code";
import { CLIENT, SERVER, type Part } from "./snippets";

type PartNode = Node<{ part: Part; selected: boolean; pick: () => void }, "part">;

function Card({ data }: NodeProps<PartNode>) {
  return (
    <>
      <Handle type="target" position={Position.Top} />
      <button
        type="button"
        onClick={data.pick}
        aria-pressed={data.selected}
        className={`pointer-events-auto w-60 rounded-md border bg-surface px-3 py-2.5 text-left ${data.selected ? "border-ink" : "border-line-strong hover:border-ink"}`}
      >
        <span className="flex items-center gap-2">
          <span
            className={`size-1.5 rounded-full ${data.selected ? "bg-ink" : "bg-line-strong"}`}
          />
          <span className="font-mono text-xs">{data.part.name}</span>
        </span>
        <span className="mt-1 block text-xs text-muted">{data.part.detail}</span>
      </button>
      <Handle type="source" position={Position.Bottom} />
    </>
  );
}

const nodeTypes = { part: Card };

function Side({
  title,
  summary,
  parts,
  labels,
  initial,
}: {
  title: string;
  summary: React.ReactNode;
  parts: Part[];
  labels: [string, string];
  initial: string;
}) {
  const [selected, setSelected] = useState(initial);
  const part = parts.find((p) => p.id === selected) ?? parts[0]!;

  const nodes: PartNode[] = parts.map((p, i) => ({
    id: p.id,
    type: "part",
    position: { x: 0, y: i * 112 },
    data: { part: p, selected: p.id === selected, pick: () => setSelected(p.id) },
    width: 240,
    height: 60,
  }));
  const edges: Edge[] = parts.slice(1).map((p, i) => ({
    id: `${parts[i]!.id}-${p.id}`,
    source: parts[i]!.id,
    target: p.id,
    type: "smoothstep",
    animated: true,
    label: labels[i],
  }));

  return (
    <div className="flex min-w-0 flex-col rounded-md border border-line bg-paper">
      <div className="border-b border-line px-4 py-3">
        <h3 className="font-serif text-2xl">{title}</h3>
        <p className="mt-1 text-sm text-muted">{summary}</p>
      </div>
      <div className="h-80">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.08, maxZoom: 1 }}
          nodesDraggable={false}
          nodesConnectable={false}
          nodesFocusable={false}
          edgesFocusable={false}
          elementsSelectable={false}
          panOnDrag={false}
          zoomOnScroll={false}
          zoomOnPinch={false}
          zoomOnDoubleClick={false}
          preventScrolling={false}
        />
      </div>
      <div className="min-w-0 border-t border-line p-3">
        <Snippet title={part.file} code={part.code} lang={part.lang} />
      </div>
    </div>
  );
}

export function Blueprint() {
  return (
    <section id="plug-in" className="border-b border-line">
      <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 sm:py-20">
        <h2 className="max-w-3xl font-serif text-4xl leading-tight sm:text-5xl">
          How it plugs in
        </h2>
        <p className="mt-3 max-w-2xl text-muted">
          Use either side alone or both together. Select a box to see the file or command behind it.
        </p>
        <div className="mt-8 grid items-start gap-4 lg:grid-cols-2">
          <Side
            title="On your laptop"
            summary={
              <>
                One command rewrites your MCP config. It reads{" "}
                <code className="font-mono text-[0.85em]">.mcp.json</code> by default; for Cursor,
                pass{" "}
                <code className="font-mono text-[0.85em] break-words">
                  --config .cursor/mcp.json
                </code>
                .
              </>
            }
            parts={CLIENT}
            labels={["rewritten by", "launches"]}
            initial="wrap"
          />
          <Side
            title="In front of your server"
            summary="A reverse proxy takes over the port clients can reach. The real server stays private."
            parts={SERVER}
            labels={["signed handshake", "private network"]}
            initial="shield"
          />
        </div>
      </div>
    </section>
  );
}
