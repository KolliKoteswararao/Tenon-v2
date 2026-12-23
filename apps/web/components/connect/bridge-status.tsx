"use client";

import { useEffect, useState } from "react";
import { CopyButton } from "../code";

const HEALTH = "http://127.0.0.1:8789/health";
const SOCKET = "ws://127.0.0.1:8789/ws";
const COMMAND =
  "tenon proxy --listen 127.0.0.1:8791 -- npx -y @modelcontextprotocol/server-filesystem .";
const EVERY_MS = 5000;

async function probe(signal: AbortSignal): Promise<boolean> {
  // A local page asks its own server, so "not running" never logs as an error.
  // A deployed page can only ask this machine from the browser.
  const local = ["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);
  try {
    const response = await fetch(local ? "/api/bridge" : HEALTH, { cache: "no-store", signal });
    const body = (await response.json()) as { running?: boolean; service?: string };
    return response.ok && (body.running === true || body.service === "tenon-proxy");
  } catch {
    return false;
  }
}

/** Watches for a local proxy: polls its health, then holds its event socket. */
function useBridge(): boolean | null {
  const [running, setRunning] = useState<boolean | null>(null);
  useEffect(() => {
    const abort = new AbortController();
    let socket: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout>;
    const check = async () => {
      const found = await probe(abort.signal);
      if (abort.signal.aborted) return;
      setRunning(found);
      if (found && !socket) {
        socket = new WebSocket(SOCKET);
        socket.onclose = () => {
          socket = null;
        };
      }
      timer = setTimeout(check, EVERY_MS);
    };
    void check();
    return () => {
      abort.abort();
      clearTimeout(timer);
      if (!socket) return;
      // Closing a socket that is still connecting logs a warning.
      if (socket.readyState === WebSocket.CONNECTING) {
        const pending = socket;
        pending.onopen = () => pending.close();
      } else socket.close();
    };
  }, []);
  return running;
}

export function BridgeStatus() {
  const running = useBridge();
  return (
    <section
      aria-label="Local proxy bridge"
      aria-live="polite"
      className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-line bg-surface px-4 py-3"
    >
      <p className="flex items-center gap-2 text-sm">
        <span aria-hidden="true" className="relative flex size-2">
          {running && (
            <span className="absolute inline-flex size-full animate-ping rounded-full bg-clean opacity-60" />
          )}
          <span
            className={`relative inline-flex size-2 rounded-full ${running ? "bg-clean" : "border border-muted"}`}
          />
        </span>
        {running === null
          ? "Looking for a local tenon-proxy"
          : running
            ? "Local tenon-proxy connected"
            : "No local tenon-proxy on 127.0.0.1:8789"}
      </p>
      {running === false && (
        <div className="flex max-w-full min-w-0 items-center gap-2">
          <code className="min-w-0 overflow-x-auto rounded-sm bg-sunken px-2 py-1 font-mono text-xs whitespace-nowrap">
            {COMMAND}
          </code>
          <CopyButton text={COMMAND} label="launch command" />
        </div>
      )}
    </section>
  );
}
