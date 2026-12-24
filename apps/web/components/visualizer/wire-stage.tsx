"use client";

import { Bot, Database, Laptop, ShieldCheck, Skull } from "lucide-react";
import { motion } from "motion/react";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { Actor, Scenario, ScenarioId, Step } from "@/lib/types";

interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}
type Boxes = Partial<Record<Actor, Box>>;
type Point = [number, number];

const COLOR = { pass: "var(--clean)", warn: "var(--tainted)", block: "var(--block)" } as const;
const ORDER: Actor[] = ["model", "proxy", "shield", "server"];

/** The polyline a packet follows, in container pixels. */
function route(boxes: Boxes, from: Actor, to: Actor, vertical: boolean): Point[] {
  const a = boxes[from];
  const b = boxes[to];
  if (!a || !b) return [];
  const attackerFirst = from === "attacker";
  if (attackerFirst || to === "attacker") {
    const rogue = attackerFirst ? a : b;
    const shield = attackerFirst ? b : a;
    const x = rogue.x + rogue.w / 2;
    const points: Point[] = vertical
      ? [
          [x, rogue.y + rogue.h],
          [x, shield.y],
        ]
      : [
          [rogue.x + rogue.w, rogue.y + rogue.h / 2],
          [shield.x + shield.w / 2, rogue.y + rogue.h / 2],
          [shield.x + shield.w / 2, shield.y + shield.h],
        ];
    return attackerFirst ? points : points.reverse();
  }
  const forward = ORDER.indexOf(from) < ORDER.indexOf(to);
  const [first, last] = forward ? [a, b] : [b, a];
  const rail = first.x + 28;
  const points: Point[] = vertical
    ? [
        [rail, first.y + first.h],
        [rail, last.y],
      ]
    : [
        [first.x + first.w, first.y + first.h / 2],
        [last.x, last.y + last.h / 2],
      ];
  return forward ? points : points.reverse();
}

const path = (points: Point[]) =>
  points.map(([x, y], i) => `${i ? "L" : "M"}${x} ${y}`).join(" ");

const GATE_GAP = 11;

/** The wire cut short at the gate: a refused packet never reaches the gateway. */
function stopAtGate(points: Point[], atStart: boolean): Point[] {
  if (points.length < 2) return points;
  const ordered = atStart ? [...points] : [...points].reverse();
  const [p, q] = [ordered[0]!, ordered[1]!];
  const length = Math.hypot(q[0] - p[0], q[1] - p[1]) || 1;
  ordered[0] = [
    p[0] + ((q[0] - p[0]) / length) * GATE_GAP,
    p[1] + ((q[1] - p[1]) / length) * GATE_GAP,
  ];
  return atStart ? ordered : ordered.reverse();
}

/** A bar across the wire just outside the gateway that refused the packet. */
function Gate({ points, atStart }: { points: Point[]; atStart: boolean }) {
  const [p, q] = atStart ? [points[0]!, points[1]!] : [points.at(-1)!, points.at(-2)!];
  const length = Math.hypot(q[0] - p[0], q[1] - p[1]) || 1;
  const [ux, uy] = [(q[0] - p[0]) / length, (q[1] - p[1]) / length];
  const [x, y] = [p[0] + ux * GATE_GAP, p[1] + uy * GATE_GAP];
  const half = 17;
  return (
    <motion.line
      initial={{ pathLength: 0, opacity: 0 }}
      animate={{ pathLength: 1, opacity: 1 }}
      transition={{ delay: 0.55, type: "spring", stiffness: 420, damping: 34, mass: 0.8 }}
      x1={x - uy * half}
      y1={y + ux * half}
      x2={x + uy * half}
      y2={y - ux * half}
      stroke="var(--block)"
      strokeWidth={4}
    />
  );
}

interface NodeProps {
  actor: Actor;
  title: string;
  where: string;
  icon: React.ReactNode;
  register: (actor: Actor, element: HTMLDivElement | null) => void;
  state?: { text: string; tone: string } | null;
  active: boolean;
  className?: string;
}

function Node({ actor, title, where, icon, register, state, active, className }: NodeProps) {
  return (
    <div
      ref={(element) => register(actor, element)}
      className={`relative z-10 rounded-md border bg-surface px-3 py-3 transition-colors ${active ? "border-ink" : "border-line-strong"} ${className ?? ""}`}
    >
      <div className="flex items-center gap-2">
        {icon}
        <span className="text-sm font-medium">{title}</span>
      </div>
      <p className="mt-1 text-xs text-muted">{where}</p>
      {state && (
        <p
          className="mt-2 flex items-center gap-1.5 font-mono text-[11px]"
          style={{ color: state.tone }}
        >
          <span className="size-1.5 rounded-full" style={{ background: state.tone }} />
          {state.text}
        </p>
      )}
    </div>
  );
}

/** The LED under a gateway: what it knows about the session at this step. */
function gatewayState(actor: "proxy" | "shield", scenario: Scenario | null, step: Step | null) {
  if (!scenario || !step) return { text: "IDLE", tone: "var(--muted)" };
  if (actor === "proxy" && scenario.id === "rogue_client") {
    return { text: "BYPASSED", tone: "var(--muted)" };
  }
  const gateway = scenario.blocked_by === "client_proxy" ? "proxy" : "shield";
  if (step.status === "block" && actor === gateway) {
    return { text: step.wire.decision ?? "BLOCK", tone: "var(--block)" };
  }
  return step.wire.taint_state === "TAINTED"
    ? { text: "TAINTED", tone: "var(--tainted)" }
    : { text: "CLEAN", tone: "var(--clean)" };
}

const icon = { size: 15, strokeWidth: 1.5 } as const;

export function WireStage({
  selected,
  scenario,
  step,
}: {
  selected: ScenarioId;
  scenario: Scenario | null;
  step: Step | null;
}) {
  const container = useRef<HTMLDivElement>(null);
  const elements = useRef(new Map<Actor, HTMLDivElement>());
  const [layout, setLayout] = useState<{ boxes: Boxes; vertical: boolean }>({
    boxes: {},
    vertical: false,
  });
  const rogue = selected === "rogue_client";

  const register = useCallback((actor: Actor, element: HTMLDivElement | null) => {
    if (element) elements.current.set(actor, element);
    else elements.current.delete(actor);
  }, []);

  useLayoutEffect(() => {
    const root = container.current;
    if (!root) return;
    const measure = () => {
      const origin = root.getBoundingClientRect();
      const boxes: Boxes = {};
      for (const [actor, element] of elements.current) {
        const r = element.getBoundingClientRect();
        boxes[actor] = { x: r.left - origin.left, y: r.top - origin.top, w: r.width, h: r.height };
      }
      const vertical = (boxes.proxy?.y ?? 0) > (boxes.model?.y ?? 0) + 4;
      setLayout({ boxes, vertical });
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(root);
    for (const element of elements.current.values()) observer.observe(element);
    return () => observer.disconnect();
  }, [rogue, step]);

  const { boxes, vertical } = layout;
  const active = step ? route(boxes, step.from, step.to, vertical) : [];
  const gateway: Actor = scenario?.blocked_by === "server_shield" ? "shield" : "proxy";
  const involves = (actor: Actor) => step?.from === actor || step?.to === actor;
  const seen = new Set(
    scenario && step
      ? scenario.steps
          .slice(0, step.index)
          // A stranger's forged frames are not part of the real handshake.
          .filter((s) => s.from !== "attacker")
          .map((s) => s.wire.phase)
      : [],
  );
  const reset = step?.wire.phase === "RST";
  const atStart = step?.from === gateway;
  const lit = step?.status === "block" ? stopAtGate(active, atStart) : active;

  return (
    <div ref={container} className="relative">
      <svg aria-hidden="true" className="pointer-events-none absolute inset-0 size-full overflow-visible">
        {(["model", "proxy", "shield"] as const).map((from, i) => (
          <path
            key={from}
            d={path(route(boxes, from, ORDER[i + 1]!, vertical))}
            fill="none"
            stroke="var(--line-strong)"
            strokeWidth={from === "proxy" ? 3 : 1}
            strokeDasharray={from === "proxy" ? "1 0" : undefined}
          />
        ))}
        {rogue && (
          <path
            d={path(route(boxes, "attacker", "shield", vertical))}
            fill="none"
            stroke="var(--line-strong)"
            strokeDasharray="4 4"
          />
        )}
        {step && active.length > 1 && (
          <g key={`${scenario?.id}-${step.index}`}>
            <motion.path
              d={path(lit)}
              fill="none"
              stroke={COLOR[step.status]}
              strokeWidth={1.5}
              initial={{ pathLength: 0 }}
              animate={{ pathLength: 1 }}
              transition={{ duration: 0.6, ease: "easeInOut" }}
            />
            <motion.path
              d={path(lit)}
              fill="none"
              stroke={COLOR[step.status]}
              strokeWidth={7}
              strokeLinecap="round"
              initial={{ pathLength: 0.07, pathOffset: 0 }}
              animate={{ pathOffset: 0.93, opacity: [1, 1, 0] }}
              transition={{ duration: 0.75, ease: "easeInOut" }}
            />
            {step.status === "block" && (
              <Gate points={active} atStart={atStart} />
            )}
          </g>
        )}
      </svg>

      <div className="grid gap-y-10 lg:grid-cols-[minmax(0,1fr)_2.5rem_minmax(0,1fr)_minmax(8rem,1.6fr)_minmax(0,1fr)_2.5rem_minmax(0,1fr)] lg:items-stretch lg:gap-y-0">
        <Node
          actor="model"
          title="AI host"
          where="Claude Code, Cursor"
          icon={<Bot {...icon} />}
          register={register}
          active={involves("model")}
          className="lg:col-start-1 lg:row-start-1"
        />
        <Node
          actor="proxy"
          title="Tenon Proxy"
          where="On your laptop"
          icon={<Laptop {...icon} />}
          register={register}
          state={gatewayState("proxy", scenario, step)}
          active={involves("proxy")}
          className="lg:col-start-3 lg:row-start-1"
        />

        <div
          className={`relative z-10 flex min-h-20 flex-col items-center justify-center gap-2 lg:col-start-4 lg:row-start-1 lg:min-h-0 lg:justify-between lg:py-1 ${rogue ? "max-lg:items-start max-lg:pl-14" : "max-lg:items-end"}`}
        >
          <p className="text-center text-xs text-muted">Signed 3-way handshake</p>
          <ol className="flex gap-1 font-mono text-[11px]" aria-label="Handshake frames">
            {["SYN", "SYN-ACK", "ACK"].map((phase) => (
              <li
                key={phase}
                className={`rounded border bg-paper px-1.5 py-0.5 ${seen.has(phase) ? "border-clean text-clean" : "border-line text-muted"}`}
              >
                {phase}
              </li>
            ))}
            {reset && (
              <li className="rounded border border-block bg-paper px-1.5 py-0.5 text-block-text">
                RST
              </li>
            )}
          </ol>
        </div>

        {rogue && (
          <Node
            actor="attacker"
            title="Rogue client"
            where="No proxy, no registered key"
            icon={<Skull {...icon} className="text-block" />}
            register={register}
            active={involves("attacker")}
            className="max-lg:ml-auto max-lg:w-3/4 lg:col-span-2 lg:col-start-2 lg:row-start-2 lg:mt-8"
          />
        )}

        <Node
          actor="shield"
          title="Tenon Shield"
          where="In front of your server"
          icon={<ShieldCheck {...icon} />}
          register={register}
          state={gatewayState("shield", scenario, step)}
          active={involves("shield")}
          className="lg:col-start-5 lg:row-start-1"
        />
        <Node
          actor="server"
          title="MCP server"
          where="Postgres, files, GitHub"
          icon={<Database {...icon} />}
          register={register}
          active={involves("server")}
          className="lg:col-start-7 lg:row-start-1"
        />
      </div>
    </div>
  );
}
