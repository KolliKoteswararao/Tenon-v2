"use client";

import { motion } from "motion/react";

export interface Tab<T extends string> {
  id: T;
  label: string;
  count?: number;
}

/** A tab strip whose underline slides between choices. Arrow keys move it. */
export function Tabs<T extends string>({
  group,
  tabs,
  active,
  onChange,
}: {
  group: string;
  tabs: Tab<T>[];
  active: T;
  onChange: (id: T) => void;
}) {
  const move = (event: React.KeyboardEvent, index: number) => {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    event.preventDefault();
    const next = tabs[(index + step + tabs.length) % tabs.length];
    if (!next) return;
    onChange(next.id);
    document.getElementById(`${group}-tab-${next.id}`)?.focus();
  };
  return (
    <div role="tablist" className="flex flex-wrap gap-x-1 border-b border-line">
      {tabs.map((tab, index) => (
        <button
          key={tab.id}
          id={`${group}-tab-${tab.id}`}
          type="button"
          role="tab"
          aria-selected={tab.id === active}
          aria-controls={`${group}-panel`}
          tabIndex={tab.id === active ? 0 : -1}
          onClick={() => onChange(tab.id)}
          onKeyDown={(event) => move(event, index)}
          className={`relative px-3 py-2.5 text-sm ${tab.id === active ? "text-ink" : "text-muted hover:text-ink"}`}
        >
          {tab.label}
          {tab.count !== undefined && <span className="ml-1.5 font-mono text-xs">{tab.count}</span>}
          {tab.id === active && (
            <motion.span
              layoutId={`${group}-underline`}
              transition={{ type: "spring", stiffness: 420, damping: 34, mass: 0.8 }}
              className="absolute inset-x-0 -bottom-px h-0.5 bg-ink"
            />
          )}
        </button>
      ))}
    </div>
  );
}
