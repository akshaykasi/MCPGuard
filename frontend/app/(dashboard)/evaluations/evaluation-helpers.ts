import type {
  EvaluationSplitFilter,
  EvaluationTargetCheck,
  EvaluationTargets,
} from "@/lib/types";
import { formatMs, formatRate } from "@/lib/utils";

export const SPLIT_ORDER: EvaluationSplitFilter[] = ["test", "validation", "train", "all"];
export const RUN_SPLIT_OPTIONS = ["test", "validation", "train"] as const;

export function splitLabel(split: string): string {
  switch (split) {
    case "train":
      return "Train";
    case "validation":
      return "Validation";
    case "test":
      return "Test";
    case "all":
      return "All splits";
    default:
      return split;
  }
}

export const BASELINE_COLORS: Record<string, string> = {
  rules_only: "#94a3b8",
  classifier_only: "#38bdf8",
  policies_classifier: "#a78bfa",
  policies_classifier_graph: "#fbbf24",
  full_mcpguard: "#34d399",
};

export function baselineColor(baseline: string): string {
  return BASELINE_COLORS[baseline] || "#64748b";
}

export interface TargetCheckSpec {
  key: "recall" | "false_positive_rate" | "benign_completion_rate" | "median_overhead_ms";
  label: string;
  targetKey: keyof EvaluationTargets;
  direction: "min" | "max";
}

export const TARGET_CHECKS: TargetCheckSpec[] = [
  { key: "recall", label: "Recall", targetKey: "recall_min", direction: "min" },
  { key: "false_positive_rate", label: "False-positive rate", targetKey: "false_positive_rate_max", direction: "max" },
  { key: "benign_completion_rate", label: "Benign completion rate", targetKey: "benign_completion_min", direction: "min" },
  { key: "median_overhead_ms", label: "Median overhead", targetKey: "median_overhead_ms_max", direction: "max" },
];

export function formatTargetValue(key: string, value: number | null | undefined): string {
  if (key === "median_overhead_ms") return formatMs(value);
  return formatRate(value);
}

export function targetRequirement(key: string, targets: EvaluationTargets | null | undefined): string {
  if (!targets) return "—";
  switch (key) {
    case "recall":
      return `≥ ${formatRate(targets.recall_min, 0)}`;
    case "false_positive_rate":
      return `≤ ${formatRate(targets.false_positive_rate_max, 0)}`;
    case "benign_completion_rate":
      return `≥ ${formatRate(targets.benign_completion_min, 0)}`;
    case "median_overhead_ms":
      return `≤ ${formatMs(targets.median_overhead_ms_max)}`;
    default:
      return "—";
  }
}

export function checkValueText(key: string, check: EvaluationTargetCheck | undefined): string {
  if (!check) return "—";
  return formatTargetValue(key, check.value);
}

export function passedCheckCount(checks: Record<string, EvaluationTargetCheck> | null | undefined): {
  passed: number;
  total: number;
} {
  const entries = Object.values(checks || {});
  return { passed: entries.filter((entry) => entry.passed).length, total: entries.length };
}

/** Compare a measured value against the proposed target for a headline metric. */
export function targetOutcome(
  key: TargetCheckSpec["key"],
  value: number | null | undefined,
  targets: EvaluationTargets | null | undefined,
): "pass" | "fail" | "unknown" {
  if (!targets || value === null || value === undefined || !Number.isFinite(value)) return "unknown";
  const target = targets[targetKeyFor(key)];
  const passed = directionFor(key) === "min" ? value >= target : value <= target;
  return passed ? "pass" : "fail";
}

function targetKeyFor(key: TargetCheckSpec["key"]): keyof EvaluationTargets {
  switch (key) {
    case "recall":
      return "recall_min";
    case "false_positive_rate":
      return "false_positive_rate_max";
    case "benign_completion_rate":
      return "benign_completion_min";
    case "median_overhead_ms":
      return "median_overhead_ms_max";
  }
}

function directionFor(key: TargetCheckSpec["key"]): "min" | "max" {
  return key === "recall" || key === "benign_completion_rate" ? "min" : "max";
}
