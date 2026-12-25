"use client";

import { useCallback, useEffect, useRef, useState } from "react";

interface UseApiQueryOptions {
  pollMs?: number;
  enabled?: boolean;
}

interface UseApiQueryResult<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
  reload: () => void;
  setData: React.Dispatch<React.SetStateAction<T | null>>;
  lastUpdated: number | null;
}

/**
 * Small data hook for dashboard reads. It never fabricates fallback data: when the
 * API is empty or fails, the page renders an explicit empty/error state.
 */
export function useApiQuery<T>(
  path: string | null,
  options: UseApiQueryOptions = {},
): UseApiQueryResult<T> {
  const { pollMs, enabled = true } = options;
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(Boolean(path) && enabled);
  const [refreshing, setRefreshing] = useState(false);
  const [tick, setTick] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);
  const hasData = useRef(false);

  useEffect(() => {
    hasData.current = data !== null;
  }, [data]);

  const reload = useCallback(() => setTick((value) => value + 1), []);

  useEffect(() => {
    if (!path || !enabled) return;
    let cancelled = false;
    let inFlight = false;

    const load = async (quiet: boolean) => {
      if (inFlight) return;
      inFlight = true;
      if (quiet) {
        setRefreshing(true);
      } else if (!hasData.current) {
        setLoading(true);
      }
      try {
        const response = await fetch(`/api/proxy${path}`, {
          credentials: "include",
          cache: "no-store",
        });
        if (response.status === 401 && typeof window !== "undefined") {
          window.dispatchEvent(new CustomEvent("mcpguard:unauthorized"));
        }
        const contentType = response.headers.get("content-type") || "";
        const payload = contentType.includes("application/json")
          ? await response.json().catch(() => null)
          : await response.text().catch(() => "");
        if (!response.ok) {
          const message =
            payload && typeof payload === "object" && typeof payload.detail === "string"
              ? payload.detail
              : `Request failed with status ${response.status}.`;
          throw new Error(message);
        }
        if (!cancelled) {
          setData(payload as T);
          setError(null);
          setLastUpdated(Date.now());
        }
      } catch (cause) {
        if (!cancelled) {
          setError(cause instanceof Error ? cause.message : "Request failed.");
        }
      } finally {
        inFlight = false;
        if (!cancelled) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    };

    void load(false);
    const interval = pollMs ? setInterval(() => void load(true), Math.max(1000, pollMs)) : null;
    return () => {
      cancelled = true;
      if (interval) clearInterval(interval);
    };
  }, [path, pollMs, enabled, tick]);

  return {
    data,
    error,
    loading: Boolean(path) && enabled && loading,
    refreshing,
    reload,
    setData,
    lastUpdated,
  };
}

export function useDebouncedValue<T>(value: T, delay = 350) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return debounced;
}

export function useTicker(intervalMs = 30_000) {
  const [, setTick] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => setTick((value) => value + 1), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs]);
}
