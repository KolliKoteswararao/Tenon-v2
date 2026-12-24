"use client";

import { useState } from "react";
import { HOSTED } from "@/lib/config";
import { Tabs } from "../tabs";
import { Alerts } from "./alerts";
import { History } from "./history";
import { Inventory } from "./inventory";
import { Keys } from "./keys";
import { Live } from "./live";
import { useGateway, type Link } from "./use-gateway";

type Id = "live" | "history" | "inventory" | "keys" | "alerts";

const LINK: Record<Link, [label: string, dot: string]> = {
  looking: ["Looking for a local proxy", "border border-muted"],
  hosted: ["Hosted: telemetry is local", "border border-muted"],
  live: ["Live on ws://127.0.0.1:8789/ws", "bg-clean"],
  locked: ["Proxy running, token needed", "bg-tainted"],
  offline: ["Offline", "border border-muted"],
};

export function Dashboard() {
  // Held here so switching tabs never drops the socket or a pending approval.
  const bridge = useGateway();
  const { link, state } = bridge;
  const [tab, setTab] = useState<Id>("live");
  const [label, dot] = LINK[link];
  const servers = [...new Set(state.sessions.map((s) => s.server))];
  const tryUndo = () => {
    setTab("history");
    // The button leaves with its panel, so keep a keyboard user on the tab it opened.
    document.getElementById("dashboard-tab-history")?.focus();
  };
  return (
    <div className="mx-auto min-h-[60vh] max-w-7xl px-4 py-10 sm:px-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <h1 className="font-serif text-4xl sm:text-5xl">Dashboard</h1>
        <p role="status" className="flex items-center gap-2 font-mono text-xs">
          <span aria-hidden="true" className={`size-2 rounded-full ${dot}`} />
          {label}
        </p>
      </div>
      <p className="mt-2 mb-5 max-w-prose text-muted">
        {HOSTED
          ? "This view runs on your own machine. Here you can try the undo preview."
          : "What your local gateway is doing right now, and the calls waiting on you."}
      </p>
      <Tabs<Id>
        group="dashboard"
        active={tab}
        onChange={setTab}
        tabs={[
          { id: "live", label: "Live Gateway", count: state.holds.length || undefined },
          { id: "history", label: "Undo & History" },
          { id: "inventory", label: "Shadow MCP" },
          // Key rotation is for whoever operates a shield, not for a visitor.
          ...(HOSTED ? [] : [{ id: "keys" as const, label: "Keys" }]),
          { id: "alerts", label: "Alerts" },
        ]}
      />
      <div
        id="dashboard-panel"
        role="tabpanel"
        aria-labelledby={`dashboard-tab-${tab}`}
        className="pt-6"
      >
        {tab === "live" && <Live {...bridge} onTryUndo={tryUndo} />}
        {tab === "history" && <History {...bridge} />}
        <div hidden={tab !== "inventory"}>
          <Inventory seen={servers} />
        </div>
        {!HOSTED && (
          <div hidden={tab !== "keys"}>
            <Keys />
          </div>
        )}
        <div hidden={tab !== "alerts"}>
          <Alerts />
        </div>
      </div>
    </div>
  );
}
