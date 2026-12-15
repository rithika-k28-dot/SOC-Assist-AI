import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { toast } from "sonner";
import { useAuth } from "@/hooks/useAuth";
import { tokenStore } from "@/services/api";
import type { LiveEvent } from "@/types";

interface LiveState {
  connected: boolean;
  events: LiveEvent[];
  lastEventAt: string | null;
}

const LiveContext = createContext<LiveState>({ connected: false, events: [], lastEventAt: null });
const MAX_EVENTS = 100;

/** Query keys refreshed by each server event. */
export function keysFor(e: LiveEvent): string[] {
  switch (e.type) {
    case "alert.new":
    case "alert.batch":
      return ["alerts", "dashboard", "live-status", "siem-status"];
    case "investigation.progress":
      return ["case", "investigations", "live-status"];
    case "investigation.completed":
      return ["case", "cases", "dashboard", "reports", "investigations", "live-status"];
    case "triage.started":
      return ["cases", "dashboard", "investigations", "live-status"];
    case "siem.degraded":
    case "siem.recovered":
      return ["health", "live-status", "siem-status"];
    case "activity":
      return ["cases", "case", "case-audit", "audit", "kdocs"];
    default:
      return [];
  }
}

function notify(e: LiveEvent) {
  const d = e.data;
  if (e.type === "investigation.completed") {
    const msg = `${d.case_number}: risk ${d.risk_score}/100 (${d.risk_level})`;
    if (Number(d.risk_score) >= 70) toast.error(`High-risk investigation ready: ${msg}`, { description: String(d.title) });
    else toast.info(`Investigation ready: ${msg}`);
  } else if (e.type === "triage.started" && d.new_case) {
    toast.warning(`Auto-triage opened ${d.case_number}`, { description: `${String(d.classification).replace(/_/g, " ")} from ${d.src_ip}` });
  } else if (e.type === "siem.degraded") {
    toast.error("Wazuh connection lost", { description: String(d.error ?? "") });
  } else if (e.type === "siem.recovered") {
    toast.success("Wazuh connection restored");
  }
}

/** Parses complete SSE messages out of a text buffer and returns the unconsumed remainder. */
export function parseSse(buffer: string, onEvent: (e: LiveEvent) => void): string {
  const parts = buffer.split("\n\n");
  const rest = parts.pop() ?? "";
  for (const part of parts) {
    const line = part.split("\n").find((l) => l.startsWith("data: "));
    if (!line) continue;
    try {
      onEvent(JSON.parse(line.slice(6)) as LiveEvent);
    } catch {
      /* ignore malformed frame */
    }
  }
  return rest;
}

function makeRefresher(qc: QueryClient) {
  const pending = new Set<string>();
  let timer: ReturnType<typeof setTimeout> | null = null;
  return (keys: string[]) => {
    keys.forEach((k) => pending.add(k));
    if (timer) return;
    timer = setTimeout(() => {
      pending.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      pending.clear();
      timer = null;
    }, 700); // bursts of alerts become one refresh
  };
}

export function LiveProvider({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  const qc = useQueryClient();
  const [connected, setConnected] = useState(false);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const refresher = useRef(makeRefresher(qc));

  useEffect(() => {
    if (!user) return;
    const abort = new AbortController();
    let retry = 1000;

    const handle = (e: LiveEvent) => {
      setEvents((prev) => [e, ...prev].slice(0, MAX_EVENTS));
      refresher.current(keysFor(e));
      notify(e);
    };

    const run = async () => {
      while (!abort.signal.aborted) {
        try {
          const res = await fetch(`${import.meta.env.VITE_API_URL ?? "/api"}/stream`, {
            headers: { Authorization: `Bearer ${tokenStore.get() ?? ""}` },
            signal: abort.signal,
          });
          if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
          setConnected(true);
          retry = 1000;
          refresher.current(["live-status", "alerts", "dashboard"]); // catch up after a reconnect
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer = parseSse(buffer + decoder.decode(value, { stream: true }), handle);
          }
        } catch {
          /* reconnect below */
        }
        setConnected(false);
        if (abort.signal.aborted) return;
        await new Promise((r) => setTimeout(r, retry));
        retry = Math.min(retry * 2, 30000);
      }
    };
    void run();
    return () => abort.abort();
  }, [user]);

  const value = useMemo(() => ({ connected, events, lastEventAt: events[0]?.ts ?? null }), [connected, events]);
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>;
}

export const useLive = () => useContext(LiveContext);
