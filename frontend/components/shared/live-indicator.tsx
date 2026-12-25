"use client";

import { Radio, WifiOff } from "lucide-react";
import { useLiveEvents } from "@/lib/live-events";
import { cn, timeAgo } from "@/lib/utils";
import { useTicker } from "@/lib/use-api-query";

const statusConfig = {
  connected: { label: "Live", className: "text-emerald-300 border-emerald-500/25 bg-emerald-500/[0.07]" },
  connecting: { label: "Connecting", className: "text-amber-300 border-amber-500/25 bg-amber-500/[0.07]" },
  reconnecting: { label: "Reconnecting", className: "text-amber-300 border-amber-500/25 bg-amber-500/[0.07]" },
  disconnected: { label: "Offline", className: "text-[#8a9ab2] border-line bg-white/[0.03]" },
  error: { label: "Link error", className: "text-red-300 border-red-500/25 bg-red-500/[0.07]" },
} as const;

export function LiveIndicator({ compact = false, className }: { compact?: boolean; className?: string }) {
  const { status, lastEventAt } = useLiveEvents();
  useTicker(15_000);
  const config = statusConfig[status];
  return (
    <div
      className={cn(
        "inline-flex items-center gap-2 rounded-full border px-2.5 py-1 text-[10.5px] font-medium",
        config.className,
        className,
      )}
      title={
        status === "connected"
          ? `WebSocket connected. Last gateway event ${lastEventAt ? timeAgo(lastEventAt) : "not yet observed"}.`
          : "Live event stream status"
      }
    >
      {status === "connected" ? (
        <span className="live-dot h-1.5 w-1.5 rounded-full bg-emerald-400" />
      ) : status === "disconnected" || status === "error" ? (
        <WifiOff className="h-3 w-3" />
      ) : (
        <Radio className="h-3 w-3 animate-pulse" />
      )}
      <span>{config.label}</span>
      {!compact && lastEventAt ? (
        <span className="hidden text-[9.5px] font-normal opacity-65 sm:inline">
          {timeAgo(lastEventAt)}
        </span>
      ) : null}
    </div>
  );
}
