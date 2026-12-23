"use client";

import { ChevronLeft, ChevronRight, Pause, Play, RotateCcw } from "lucide-react";
import { motion, useInView } from "motion/react";
import { useCallback, useEffect, useRef, useState } from "react";
import { simulate } from "@/lib/api";
import { SCENARIOS } from "@/lib/scenarios";
import type { Scenario, ScenarioId } from "@/lib/types";
import { useApp } from "../providers";
import { Inspector } from "./inspector";
import { WireStage } from "./wire-stage";

const STEP_MS = 1900;
const control =
  "grid size-8 shrink-0 place-items-center rounded border border-line hover:border-ink disabled:opacity-35 disabled:hover:border-line";

export function Visualizer() {
  const { request } = useApp();
  const [selected, setSelected] = useState<ScenarioId>("rug_pull");
  const [scenario, setScenario] = useState<Scenario | null>(null);
  const [index, setIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const section = useRef<HTMLElement>(null);
  const visible = useInView(section, { once: true, amount: 0.2 });
  const inflight = useRef<AbortController | null>(null);
  const started = useRef(false);

  /** Runs the attack on the worker again: every replay is a fresh signed run. */
  const run = useCallback(async (id: ScenarioId) => {
    started.current = true;
    inflight.current?.abort();
    const abort = new AbortController();
    inflight.current = abort;
    setSelected(id);
    setScenario(null);
    setError(null);
    setPlaying(false);
    setBusy(true);
    try {
      const next = await simulate(id, abort.signal);
      const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
      setScenario(next);
      // Without motion, open on the verdict instead of playing toward it.
      setIndex(still ? next.steps.length - 1 : 0);
      setPlaying(!still);
    } catch (cause) {
      if (abort.signal.aborted) return;
      setError(cause instanceof Error ? cause.message : String(cause));
    }
    setBusy(false);
  }, []);

  useEffect(() => {
    if (visible && !started.current) void run("rug_pull");
  }, [visible, run]);

  useEffect(() => {
    if (request) void run(request.id);
  }, [request, run]);

  const last = (scenario?.steps.length ?? 1) - 1;
  useEffect(() => {
    if (!playing) return;
    if (index >= last) {
      setPlaying(false);
      return;
    }
    const timer = setTimeout(() => setIndex((i) => i + 1), STEP_MS);
    return () => clearTimeout(timer);
  }, [playing, index, last]);

  const step = scenario?.steps[index] ?? null;
  const copy = SCENARIOS.find((s) => s.id === selected)!;
  const go = (next: number) => {
    setPlaying(false);
    setIndex(Math.min(Math.max(next, 0), last));
  };

  return (
    <section ref={section} id="how-it-works" className="border-b border-line">
      <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 sm:py-20">
        <h2 className="max-w-3xl font-serif text-4xl leading-tight sm:text-5xl">
          Watch four attacks meet the wire
        </h2>
        <p className="mt-3 max-w-2xl text-muted">
          Each one runs on your tenon-worker through the same Rust state machine the proxy and shield
          use. The headers, hashes and receipts below are what it produced.
        </p>

        <div role="group" aria-label="Attack scenarios" className="mt-8 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {SCENARIOS.map((s, i) => (
            <button
              key={s.id}
              type="button"
              aria-pressed={selected === s.id}
              onClick={() => void run(s.id)}
              className={`relative min-w-0 rounded-md border px-3 py-2.5 text-left text-sm ${selected === s.id ? "border-ink bg-surface" : "border-line hover:border-line-strong"}`}
            >
              <span className="mr-2 font-mono text-xs text-muted">{i + 1}</span>
              {s.label}
              {selected === s.id && (
                <motion.span
                  layoutId="scenario-mark"
                  transition={{ type: "spring", stiffness: 420, damping: 34, mass: 0.8 }}
                  className="absolute inset-x-3 -bottom-px h-0.5 bg-ink"
                />
              )}
            </button>
          ))}
        </div>

        <div className="mt-4 rounded-md border border-line bg-paper p-4 sm:p-6">
          <WireStage selected={selected} scenario={scenario} step={step} />
        </div>

        {error ? (
          <div role="alert" className="mt-3 rounded-md border border-block bg-surface p-4">
            <p className="text-sm break-words">{error}</p>
            <button
              type="button"
              onClick={() => void run(selected)}
              className="mt-3 rounded bg-ink px-3 py-1.5 text-sm text-paper"
            >
              Run again
            </button>
          </div>
        ) : (
          <div className="my-3 flex items-center gap-2">
            <button
              type="button"
              className={control}
              onClick={() => go(index - 1)}
              disabled={!scenario || index === 0}
              aria-label="Previous step"
            >
              <ChevronLeft size={15} />
            </button>
            <button
              type="button"
              className={control}
              disabled={!scenario}
              aria-label={playing ? "Pause" : index >= last ? "Replay" : "Play"}
              onClick={() => {
                if (playing) setPlaying(false);
                else if (index >= last) void run(selected);
                else setPlaying(true);
              }}
            >
              {playing ? (
                <Pause size={14} />
              ) : scenario && index >= last ? (
                <RotateCcw size={14} />
              ) : (
                <Play size={14} />
              )}
            </button>
            <button
              type="button"
              className={control}
              onClick={() => go(index + 1)}
              disabled={!scenario || index >= last}
              aria-label="Next step"
            >
              <ChevronRight size={15} />
            </button>
            <ol className="flex min-w-0 flex-1 gap-1" aria-label="Steps">
              {scenario?.steps.map((s, i) => (
                <li key={s.index} className="min-w-0 flex-1">
                  <button
                    type="button"
                    onClick={() => go(i)}
                    aria-current={i === index ? "step" : undefined}
                    aria-label={`Step ${s.index}: ${s.title}`}
                    className="block w-full py-2 text-left"
                  >
                    <span
                      className="block h-1 rounded-full"
                      style={{
                        background:
                          i > index
                            ? "var(--line)"
                            : s.status === "block"
                              ? "var(--block)"
                              : s.status === "warn"
                                ? "var(--tainted)"
                                : "var(--clean)",
                      }}
                    />
                    <span
                      className={`mt-1 block truncate font-mono text-[11px] ${i === index ? "text-ink" : "text-muted"}`}
                    >
                      {s.wire.phase}
                    </span>
                  </button>
                </li>
              ))}
              {!scenario && busy && (
                <li className="text-sm text-muted">Running the attack on the worker…</li>
              )}
            </ol>
          </div>
        )}

        <Inspector copy={copy} step={step} />
      </div>
    </section>
  );
}
