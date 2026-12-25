"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api } from "@/lib/api";
import type { SecuritySocketEvent } from "@/lib/types";

export type LiveStatus = "connecting" | "connected" | "reconnecting" | "disconnected" | "error";

interface LiveContextValue {
  status: LiveStatus;
  events: SecuritySocketEvent[];
  lastEventAt: string | null;
  serverTime: string | null;
  notice: string | null;
  clearEvents: () => void;
  subscribe: (handler: (event: SecuritySocketEvent) => void) => () => void;
}

const LiveContext = createContext<LiveContextValue | null>(null);

const WS_BASE = (process.env.NEXT_PUBLIC_WS_URL || "ws://127.0.0.1:8000").replace(/\/$/, "");

export function LiveEventsProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<LiveStatus>("connecting");
  const [events, setEvents] = useState<SecuritySocketEvent[]>([]);
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);
  const [serverTime, setServerTime] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const subscribers = useRef<Set<(event: SecuritySocketEvent) => void>>(new Set());

  const subscribe = useCallback((handler: (event: SecuritySocketEvent) => void) => {
    subscribers.current.add(handler);
    return () => {
      subscribers.current.delete(handler);
    };
  }, []);

  const clearEvents = useCallback(() => setEvents([]), []);

  useEffect(() => {
    let stopped = false;
    let socket: WebSocket | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let heartbeat: ReturnType<typeof setInterval> | null = null;
    let attempt = 0;

    const scheduleReconnect = () => {
      if (stopped) return;
      if (retryTimer) return;
      const delay = Math.min(20_000, 1_500 * 2 ** Math.min(attempt, 4));
      attempt += 1;
      setStatus("reconnecting");
      retryTimer = setTimeout(() => {
        retryTimer = null;
        void connect();
      }, delay);
    };

    const connect = async () => {
      if (stopped) return;
      setStatus((current) => (current === "connected" ? current : attempt === 0 ? "connecting" : "reconnecting"));
      try {
        const { ticket } = await api.auth.wsTicket();
        if (stopped) return;
        const ws = new WebSocket(
          `${WS_BASE}/ws/security-events?ticket=${encodeURIComponent(ticket)}`,
        );
        socket = ws;
        ws.onopen = () => {
          attempt = 0;
          setStatus("connected");
          if (heartbeat) clearInterval(heartbeat);
          heartbeat = setInterval(() => {
            if (ws.readyState === WebSocket.OPEN) ws.send("ping");
          }, 25_000);
        };
        ws.onmessage = (message) => {
          let payload: unknown;
          try {
            payload = JSON.parse(String(message.data));
          } catch {
            return;
          }
          if (!payload || typeof payload !== "object") return;
          const typed = payload as { type?: string };
          if (typed.type === "connected") {
            const connected = payload as { server_time?: string; notice?: string };
            setServerTime(connected.server_time || null);
            setNotice(connected.notice || null);
            return;
          }
          if (typed.type === "security_event") {
            const event = payload as SecuritySocketEvent;
            setLastEventAt(event.timestamp);
            setEvents((current) => [event, ...current].slice(0, 100));
            for (const handler of subscribers.current) {
              try {
                handler(event);
              } catch {
                // A broken consumer must not terminate the shared live feed.
              }
            }
          }
        };
        ws.onerror = () => {
          if (!stopped) setStatus("error");
        };
        ws.onclose = () => {
          if (heartbeat) {
            clearInterval(heartbeat);
            heartbeat = null;
          }
          if (socket === ws) socket = null;
          if (!stopped) scheduleReconnect();
        };
      } catch {
        if (!stopped) scheduleReconnect();
      }
    };

    void connect();
    return () => {
      stopped = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (heartbeat) clearInterval(heartbeat);
      setStatus("disconnected");
      socket?.close(1000, "Provider unmounted");
    };
  }, []);

  const value = useMemo<LiveContextValue>(
    () => ({ status, events, lastEventAt, serverTime, notice, clearEvents, subscribe }),
    [status, events, lastEventAt, serverTime, notice, clearEvents, subscribe],
  );

  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>;
}

export function useLiveEvents() {
  const context = useContext(LiveContext);
  if (!context) throw new Error("useLiveEvents must be used inside LiveEventsProvider");
  return context;
}

export function useLiveEventFeed(handler: (event: SecuritySocketEvent) => void) {
  const { subscribe } = useLiveEvents();
  const ref = useRef(handler);
  useEffect(() => {
    ref.current = handler;
  }, [handler]);
  useEffect(() => subscribe((event) => ref.current(event)), [subscribe]);
}
