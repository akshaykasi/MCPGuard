"use client";

import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

interface TooltipPayloadItem {
  name?: string;
  value?: number | string;
  color?: string;
  dataKey?: string;
  payload?: Record<string, unknown>;
}

export function ChartTooltip({
  active,
  payload,
  label,
  valueFormatter,
  labelFormatter,
}: {
  active?: boolean;
  payload?: TooltipPayloadItem[];
  label?: string | number;
  valueFormatter?: (value: number | string, name?: string) => ReactNode;
  labelFormatter?: (label: string | number | undefined) => ReactNode;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-[#2a3b55] bg-[#0c1727]/95 px-3 py-2 shadow-2xl backdrop-blur">
      <p className="mb-1.5 text-[10.5px] font-medium uppercase tracking-wide text-[#8294ad]">
        {labelFormatter ? labelFormatter(label) : label}
      </p>
      <div className="space-y-1">
        {payload.map((item, index) => (
          <div key={`${item.dataKey || item.name}-${index}`} className="flex items-center justify-between gap-5 text-[11.5px]">
            <span className="flex items-center gap-1.5 text-[#9fb0c6]">
              <span
                className="h-1.5 w-1.5 rounded-full"
                style={{ backgroundColor: item.color || "#34d399" }}
              />
              {item.name}
            </span>
            <span className="mono text-[#e2ebf8]">
              {valueFormatter ? valueFormatter(item.value ?? "", item.name) : item.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function RiskBar({ score, className }: { score: number; className?: string }) {
  const value = Math.max(0, Math.min(100, score));
  const color = value >= 80 ? "#f87171" : value >= 60 ? "#fb923c" : value >= 30 ? "#fbbf24" : "#34d399";
  return (
    <div className={cn("flex items-center gap-2", className)}>
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-white/[0.07]">
        <div className="h-full rounded-full" style={{ width: `${value}%`, backgroundColor: color }} />
      </div>
      <span className="mono text-[11px] text-[#b8c6d9]">{value}</span>
    </div>
  );
}

export function DistributionBar({
  segments,
  className,
}: {
  segments: Array<{ label: string; value: number; color: string }>;
  className?: string;
}) {
  const total = segments.reduce((sum, segment) => sum + segment.value, 0);
  return (
    <div className={cn("space-y-2", className)}>
      <div className="flex h-2 overflow-hidden rounded-full bg-white/[0.05]">
        {total > 0
          ? segments.map((segment) => (
              <div
                key={segment.label}
                className="h-full"
                style={{ width: `${(segment.value / total) * 100}%`, backgroundColor: segment.color }}
                title={`${segment.label}: ${segment.value}`}
              />
            ))
          : null}
      </div>
      <div className="flex flex-wrap gap-x-4 gap-y-1">
        {segments.map((segment) => (
          <div key={segment.label} className="flex items-center gap-1.5 text-[10.5px] text-muted">
            <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: segment.color }} />
            <span>{segment.label}</span>
            <span className="mono text-[#c2cfe0]">{segment.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
