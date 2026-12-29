"use client";

import { Activity, RefreshCw } from "lucide-react";
import { useApiQuery } from "@/lib/use-api-query";
import type { HealthResponse } from "@/lib/types";
import { cn, formatNumber } from "@/lib/utils";
import { Button } from "@/components/ui/button";

/**
 * Public, unauthenticated health badge for the landing page. It reflects the
 * real /health response and never substitutes sample figures when the API is
 * unreachable.
 */
export function PublicHealthBadge({ className }: { className?: string }) {
  const { data, error, loading, refreshing, reload } = useApiQuery<HealthResponse>("/health", {
    pollMs: 30_000,
  });

  if (data) {
    const ok = data.status === "ok" && data.database.ok;
    return (
      <div
        className={cn(
          "inline-flex flex-wrap items-center gap-x-3 gap-y-1 rounded-full border px-3 py-1.5 text-[11px]",
          ok
            ? "border-emerald-500/25 bg-emerald-500/[0.07] text-emerald-200"
            : "border-amber-500/25 bg-amber-500/[0.07] text-amber-200",
        )}
        role="status"
        aria-live="polite"
        data-testid="public-health-badge"
      >
        <span className="flex items-center gap-1.5 font-medium">
          <span
            className={cn(
              "live-dot h-1.5 w-1.5 rounded-full",
              ok ? "bg-emerald-400" : "bg-amber-400",
            )}
          />
          {ok ? "Gateway online" : `Gateway ${data.status}`}
        </span>
        <span className="text-[10.5px] opacity-75">
          {data.service} v{data.version}
        </span>
        {data.database.ok ? (
          <span className="mono text-[10px] opacity-75">
            {formatNumber(data.gateway.registered_servers)} servers ·{" "}
            {formatNumber(data.gateway.registered_tools)} tools ·{" "}
            {formatNumber(data.events.stored)} events
          </span>
        ) : (
          <span className="text-[10px] opacity-80">database unavailable</span>
        )}
      </div>
    );
  }

  if (loading) {
    return (
      <div
        className={cn(
          "inline-flex items-center gap-2 rounded-full border border-line bg-white/[0.025] px-3 py-1.5 text-[11px] text-muted",
          className,
        )}
        role="status"
        aria-live="polite"
      >
        <RefreshCw className="h-3 w-3 animate-spin" />
        Checking gateway health…
      </div>
    );
  }

  return (
    <div
      className={cn(
        "inline-flex flex-wrap items-center gap-2 rounded-full border border-amber-500/25 bg-amber-500/[0.05] px-3 py-1.5 text-[11px] text-amber-200/90",
        className,
      )}
      role="status"
      aria-live="polite"
    >
      <Activity className="h-3 w-3" />
      <span>Health endpoint unreachable{error ? ` — ${error}` : ""}</span>
      <Button
        variant="ghost"
        size="icon-xs"
        onClick={reload}
        disabled={refreshing}
        aria-label="Retry health check"
        className="h-5 w-5 text-amber-200"
      >
        <RefreshCw className={cn("h-3 w-3", refreshing && "animate-spin")} />
      </Button>
    </div>
  );
}
