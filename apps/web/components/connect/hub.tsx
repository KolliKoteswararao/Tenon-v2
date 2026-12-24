"use client";

import { useState } from "react";
import { REPO_GIT } from "@/lib/nav";
import { Tabs } from "../tabs";
import { BridgeStatus } from "./bridge-status";
import { ClientConfigConnector } from "./client-config";
import { GitHubConnector } from "./github";
import { ShieldConnector } from "./shield";

type Id = "github" | "client" | "shield";

export function ConnectHub() {
  const [tab, setTab] = useState<Id>("github");
  const [source, setSource] = useState(REPO_GIT);
  return (
    <div className="mx-auto min-h-[60vh] max-w-7xl px-4 py-10 sm:px-6">
      <h1 className="font-serif text-4xl sm:text-5xl">Connectors</h1>
      <p className="mt-2 mb-5 max-w-prose text-muted">
        Scan what you have on GitHub, put a proxy in front of your agent, or a shield in front of
        your server.
      </p>
      <BridgeStatus />
      <div className="mt-6">
        <Tabs<Id>
          group="connect"
          active={tab}
          onChange={setTab}
          tabs={[
            { id: "github", label: "GitHub" },
            { id: "client", label: "Claude Code, Cursor, Windsurf" },
            { id: "shield", label: "Server Shield" },
          ]}
        />
        <div
          id="connect-panel"
          role="tabpanel"
          aria-labelledby={`connect-tab-${tab}`}
          className="pt-6"
        >
          {/* Kept mounted so switching tabs never loses what was typed. */}
          <div hidden={tab !== "github"}>
            <GitHubConnector source={source} onSource={setSource} />
          </div>
          <div hidden={tab !== "client"}>
            <ClientConfigConnector />
          </div>
          <div hidden={tab !== "shield"}>
            <ShieldConnector source={source} onSource={setSource} />
          </div>
        </div>
      </div>
    </div>
  );
}
