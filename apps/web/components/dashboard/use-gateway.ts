"use client";

import { useCallback, useEffect, useReducer, useState } from "react";
import { HOSTED } from "@/lib/config";
import { EMPTY, parseEvent, reduce, type Gateway, type GatewayEvent } from "@/lib/gateway";

export const BRIDGE = "http://127.0.0.1:8789";
const SOCKET = "ws://127.0.0.1:8789/ws";
const RETRY_MS = 3000;
/** A pasted token, kept for this tab only. */
const STORE = "tenon-bridge-token";

export type Link = "hosted" | "looking" | "live" | "offline" | "locked";

export interface Bridge {
  link: Link;
  state: Gateway;
  /** The secret the live connection was opened with; approvals need it. */
  token: string | null;
  /** Why the proxy is running but not connected. */
  problem: string | null;
  submitToken: (token: string) => void;
}

/**
 * Is a proxy listening? A page served locally asks its own server first, so that
 * "not running" never shows up as a console error.
 */
async function probe(signal: AbortSignal): Promise<boolean> {
  const local = ["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);
  try {
    const response = await fetch(local ? "/api/bridge" : `${BRIDGE}/health`, {
      cache: "no-store",
      signal,
    });
    const body = (await response.json()) as { running?: boolean; service?: string };
    return response.ok && (body.running === true || body.service === "tenon-proxy");
  } catch {
    return false;
  }
}

/** A pasted token, else the one the local web app may read from disk. */
async function findToken(signal: AbortSignal): Promise<{ token: string } | { problem: string }> {
  const pasted = sessionStorage.getItem(STORE);
  if (pasted) return { token: pasted };
  try {
    const response = await fetch("/api/bridge/token", { method: "POST", signal });
    const body = (await response.json()) as { token?: string; error?: string };
    if (response.ok && body.token) return { token: body.token };
    return { problem: body.error ?? "The web app could not read the bridge token." };
  } catch {
    return { problem: "The web app could not read the bridge token." };
  }
}

type Action = GatewayEvent | { type: "reconnected" };

// A new connection replays what is still pending, so old cards are dropped first.
const apply = (state: Gateway, action: Action): Gateway =>
  action.type === "reconnected" ? { ...state, holds: [] } : reduce(state, action);

/** The live event stream, reconnecting for as long as the page is open. */
export function useGateway(): Bridge {
  const [link, setLink] = useState<Link>(HOSTED ? "hosted" : "looking");
  const [state, dispatch] = useReducer(apply, EMPTY);
  const [token, setToken] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  const submitToken = useCallback((value: string) => {
    sessionStorage.setItem(STORE, value.trim());
    setAttempt((n) => n + 1);
  }, []);

  useEffect(() => {
    if (HOSTED) return;
    const abort = new AbortController();
    let socket: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout>;
    // Never offered twice: a refused upgrade is a console error each time.
    let refused: string | null = null;
    const retry = () => {
      timer = setTimeout(connect, RETRY_MS);
    };
    const drop = (next: Link, why: string | null) => {
      dispatch({ type: "reconnected" });
      setToken(null);
      setProblem(why);
      setLink(next);
    };
    const connect = async () => {
      const running = await probe(abort.signal);
      if (abort.signal.aborted) return;
      if (!running) {
        refused = null;
        drop("offline", null);
        return retry();
      }
      const found = await findToken(abort.signal);
      if (abort.signal.aborted) return;
      if ("problem" in found) {
        drop("locked", found.problem);
        return retry();
      }
      if (found.token === refused) return retry();
      let opened = false;
      socket = new WebSocket(SOCKET, ["tenon", `tenon-token.${found.token}`]);
      socket.onopen = () => {
        opened = true;
        dispatch({ type: "reconnected" });
        setToken(found.token);
        setProblem(null);
        setLink("live");
      };
      socket.onmessage = (message) => {
        const event = parseEvent(String(message.data));
        if (event) dispatch(event);
      };
      socket.onclose = () => {
        if (abort.signal.aborted) return;
        if (opened) drop("offline", null);
        else {
          refused = found.token;
          sessionStorage.removeItem(STORE);
          drop(
            "locked",
            `The proxy refused this token, or does not trust ${location.origin}. Paste the contents of the running proxy's .tenon/bridge.token.`,
          );
        }
        retry();
      };
    };
    // A token the hex check rejects would make `new WebSocket` throw.
    const pasted = sessionStorage.getItem(STORE);
    if (pasted && !/^[0-9a-f]{64}$/.test(pasted)) {
      sessionStorage.removeItem(STORE);
      drop("locked", "A bridge token is 64 hexadecimal characters.");
      retry();
    } else void connect();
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
  }, [attempt]);

  return { link, state, token, problem, submitToken };
}
