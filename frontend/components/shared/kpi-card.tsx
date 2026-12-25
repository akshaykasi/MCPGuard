import type { LucideIcon } from "lucide-react";
import { ArrowDownRight, ArrowUpRight, Minus } from "lucide-react";
import { cn, formatNumber } from "@/lib/utils";
import { Skeleton } from "@/components/ui/skeleton";

const accentStyles = {
  neutral: "text-[#dbe6f5]",
  success: "text-emerald-300",
  info: "text-sky-300",
  warning: "text-amber-300",
  danger: "text-red-300",
  violet: "text-violet-300",
} as const;

const iconStyles = {
  neutral: "border-line bg-white/[0.035] text-[#a8b8ce]",
  success: "border-emerald-500/20 bg-emerald-500/10 text-emerald-300",
  info: "border-sky-500/20 bg-sky-500/10 text-sky-300",
  warning: "border-amber-500/20 bg-amber-500/10 text-amber-300",
  danger: "border-red-500/20 bg-red-500/10 text-red-300",
  violet: "border-violet-500/20 bg-violet-500/10 text-violet-300",
} as const;

export type KpiAccent = keyof typeof accentStyles;

export function KpiCard({
  label,
  value,
  hint,
  icon: Icon,
  accent = "neutral",
  delta,
  deltaLabel,
  loading,
  className,
}: {
  label: string;
  value: string | number | null | undefined;
  hint?: string;
  icon?: LucideIcon;
  accent?: KpiAccent;
  delta?: number | null;
  deltaLabel?: string;
  loading?: boolean;
  className?: string;
}) {
  const showDelta = delta !== undefined && delta !== null && Number.isFinite(delta);
  const positive = showDelta && delta > 0;
  const negative = showDelta && delta < 0;
  const flat = showDelta && delta === 0;

  return (
    <div className={cn("panel panel-hover relative overflow-hidden px-4 py-3.5", className)}>
      <div className="flex items-start justify-between gap-2">
        <p className="text-[10.5px] font-medium uppercase tracking-[0.07em] text-[#7f90a8]">{label}</p>
        {Icon ? (
          <span className={cn("rounded-md border p-1.5", iconStyles[accent])}>
            <Icon className="h-3.5 w-3.5" />
          </span>
        ) : null}
      </div>
      {loading ? (
        <Skeleton className="mt-3 h-7 w-24" />
      ) : (
        <p className={cn("mono mt-2 text-[26px] font-semibold leading-none tracking-tight", accentStyles[accent])}>
          {typeof value === "number" ? formatNumber(value) : value || "—"}
        </p>
      )}
      <div className="mt-2.5 flex min-h-4 flex-wrap items-center gap-x-2 gap-y-1">
        {showDelta ? (
          <span
            className={cn(
              "inline-flex items-center gap-0.5 text-[10.5px] font-medium",
              positive && "text-amber-300",
              negative && "text-emerald-300",
              flat && "text-muted",
            )}
          >
            {positive ? <ArrowUpRight className="h-3 w-3" /> : negative ? <ArrowDownRight className="h-3 w-3" /> : <Minus className="h-3 w-3" />}
            {Math.abs(delta).toFixed(1)}%
          </span>
        ) : null}
        {hint ? <span className="truncate text-[10.5px] text-[#6d7f97]">{hint}</span> : null}
        {deltaLabel ? <span className="text-[10px] text-[#5e7089]">{deltaLabel}</span> : null}
      </div>
    </div>
  );
}

export function Metric({
  label,
  value,
  tone,
  className,
}: {
  label: string;
  value: string | number;
  tone?: "success" | "danger" | "warning" | "info" | "neutral";
  className?: string;
}) {
  return (
    <div className={cn("min-w-0", className)}>
      <p className="text-[10px] uppercase tracking-wide text-[#6d7f97]">{label}</p>
      <p className={cn("mono mt-1 text-sm font-medium", tone ? accentStyles[tone] : "text-[#dbe6f5]")}>
        {value}
      </p>
    </div>
  );
}

export function changePercent(current: number, previous: number): number | null {
  if (!Number.isFinite(current) || !Number.isFinite(previous)) return null;
  if (previous === 0) return current === 0 ? 0 : null;
  return ((current - previous) / previous) * 100;
}
