"use client";

import { useEffect, useReducer, useState } from "react";
import { EMPTY, parseEvent, reduce, type Gateway, type GatewayEvent } from "@/lib/gateway";

export const BRIDGE = "http://127.0.0.1:8789";
const SOCKET = "ws://127.0.0.1:8789/ws";
const RETRY_MS = 3000;

export type Link = "looking" | "live" | "offline";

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

type Action = GatewayEvent | { type: "reconnected" };

// A new connection replays what is still pending, so old cards are dropped first.
const apply = (state: Gateway, action: Action): Gateway =>
  action.type === "reconnected" ? { ...state, holds: [] } : reduce(state, action);

/** The live event stream, reconnecting for as long as the page is open. */
export function useGateway(): { link: Link; state: Gateway } {
  const [link, setLink] = useState<Link>("looking");
  const [state, dispatch] = useReducer(apply, EMPTY);

  useEffect(() => {
    const abort = new AbortController();
    let socket: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout>;
    const retry = () => {
      timer = setTimeout(connect, RETRY_MS);
    };
    const connect = async () => {
      const found = await probe(abort.signal);
      if (abort.signal.aborted) return;
      if (!found) {
        dispatch({ type: "reconnected" });
        setLink("offline");
        return retry();
      }
      socket = new WebSocket(SOCKET);
      socket.onopen = () => {
        dispatch({ type: "reconnected" });
        setLink("live");
      };
      socket.onmessage = (message) => {
        const event = parseEvent(String(message.data));
        if (event) dispatch(event);
      };
      socket.onclose = () => {
        if (abort.signal.aborted) return;
        dispatch({ type: "reconnected" });
        setLink("offline");
        retry();
      };
    };
    void connect();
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

  return { link, state };
}
