"use client";

import type { BehaviorAssessment, BehaviorTrainResultItem } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

export function fixed(value: number | null | undefined, digits = 2): string {
  return typeof value === "number" && Number.isFinite(value) ? value.toFixed(digits) : "—";
}

export function formatFeatureName(name: string): string {
  return name.replace(/_/g, " ");
}

export interface BehaviorDriver {
  feature: string;
  value: number | null;
  baseline_median: number | null;
  baseline_p05: number | null;
  baseline_p95: number | null;
  standardized_deviation: number | null;
  direction: "above_baseline" | "below_baseline" | "unknown";
}

function toNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** Parse the free-form driver records returned by the behavioral engine. */
export function parseDrivers(raw: Array<Record<string, unknown>> | null | undefined): BehaviorDriver[] {
  if (!Array.isArray(raw)) return [];
  const drivers: BehaviorDriver[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry.feature !== "string" || !entry.feature) continue;
    const rawDirection = typeof entry.direction === "string" ? entry.direction : "";
    drivers.push({
      feature: entry.feature,
      value: toNumber(entry.value),
      baseline_median: toNumber(entry.baseline_median),
      baseline_p05: toNumber(entry.baseline_p05),
      baseline_p95: toNumber(entry.baseline_p95),
      standardized_deviation: toNumber(entry.standardized_deviation),
      direction:
        rawDirection === "above_baseline" || rawDirection === "below_baseline"
          ? rawDirection
          : "unknown",
    });
  }
  return drivers;
}

export function DriverChips({ drivers, max = 2 }: { drivers: BehaviorDriver[]; max?: number }) {
  if (drivers.length === 0) {
    return <span className="text-[10.5px] text-[#5f7189]">no reported driver</span>;
  }
  const visible = drivers.slice(0, max);
  return (
    <span className="flex flex-wrap items-center gap-1">
      {visible.map((driver) => (
        <Badge
          key={driver.feature}
          tone={
            driver.direction === "above_baseline"
              ? "warning"
              : driver.direction === "below_baseline"
                ? "info"
                : "neutral"
          }
          className="mono max-w-[190px] truncate normal-case tracking-normal"
          title={`${driver.feature}: ${fixed(driver.value, 3)} vs baseline median ${fixed(driver.baseline_median, 3)} (p05 ${fixed(driver.baseline_p05, 3)} – p95 ${fixed(driver.baseline_p95, 3)}); standardized deviation ${fixed(driver.standardized_deviation, 2)}`}
        >
          {formatFeatureName(driver.feature)}
          {driver.standardized_deviation !== null
            ? ` ${driver.standardized_deviation > 0 ? "+" : ""}${driver.standardized_deviation.toFixed(1)}σ`
            : ""}
        </Badge>
      ))}
      {drivers.length > visible.length ? (
        <span className="text-[9.5px] text-[#61738b]">+{drivers.length - visible.length}</span>
      ) : null}
    </span>
  );
}

/**
 * Visualizes an anomaly score on the [0, 1] calibrated scale with a tick at the
 * configured detection threshold. The colors mirror the action policy:
 * below threshold = within baseline, at/above threshold = flagged, at/above the
 * high-anomaly threshold (0.85) = human approval recommended.
 */
export function AnomalyMeter({
  score,
  threshold,
  highThreshold = 0.85,
  className,
}: {
  score: number | null | undefined;
  threshold: number;
  highThreshold?: number;
  className?: string;
}) {
  const value =
    typeof score === "number" && Number.isFinite(score) ? Math.max(0, Math.min(1, score)) : null;
  const flagged = value !== null && value >= threshold;
  const high = value !== null && value >= highThreshold;
  const color = value === null ? "#64748b" : high ? "#f87171" : flagged ? "#fbbf24" : "#34d399";
  const markerLeft = Math.max(0, Math.min(1, threshold)) * 100;

  return (
    <div className={cn("space-y-1.5", className)}>
      <div className="relative h-2 w-full overflow-hidden rounded-full bg-white/[0.06]">
        {value !== null ? (
          <div className="h-full rounded-full" style={{ width: `${value * 100}%`, backgroundColor: color }} />
        ) : null}
        <span
          className="absolute top-0 h-full w-px bg-white/60"
          style={{ left: `${markerLeft}%` }}
          title={`Threshold ${threshold.toFixed(2)}`}
        />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5 text-[9.5px] text-[#61738b]">
        <span>
          threshold <span className="mono text-[#9fb0c6]">{threshold.toFixed(2)}</span>
        </span>
        <span>
          high-anomaly <span className="mono text-[#9fb0c6]">{highThreshold.toFixed(2)}</span>
        </span>
      </div>
    </div>
  );
}

export function describeTrainResult(item: BehaviorTrainResultItem): string {
  switch (item.status) {
    case "trained":
      return `Baseline fitted from ${item.sample_count ?? 0} eligible live events${
        item.model_version ? ` as ${item.model_version}` : ""
      }.`;
    case "up_to_date":
      return `Already up to date${
        item.model_version ? ` on ${item.model_version}` : ""
      }; the existing baseline was reused without refitting.`;
    case "insufficient_events": {
      const base = `Found ${item.sample_count ?? 0} of ${
        item.required_samples ?? 0
      } required eligible live events in the training window. No new baseline was fitted.`;
      return item.profile?.status === "active"
        ? `${base} The existing active baseline was not replaced.`
        : `${base} The profile remains in cold_start.`;
    }
    case "error":
      return item.error || item.message || "Training failed.";
    default:
      return item.message || (item.model_version ? `Model version ${item.model_version}.` : "Completed.");
  }
}

export function assessmentDrivers(assessment: Pick<BehaviorAssessment, "top_drivers">): BehaviorDriver[] {
  return parseDrivers(assessment.top_drivers);
}
