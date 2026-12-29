import { describe, expect, it } from "vitest";
import {
  baselineColor,
  checkValueText,
  formatTargetValue,
  passedCheckCount,
  splitLabel,
  targetOutcome,
  targetRequirement,
  TARGET_CHECKS,
} from "../app/(dashboard)/evaluations/evaluation-helpers";
import { TARGETS } from "./helpers/fixtures";

describe("splitLabel", () => {
  it("labels known splits and passes through unknown values", () => {
    expect(splitLabel("train")).toBe("Train");
    expect(splitLabel("validation")).toBe("Validation");
    expect(splitLabel("test")).toBe("Test");
    expect(splitLabel("all")).toBe("All splits");
    expect(splitLabel("custom")).toBe("custom");
  });
});

describe("baselineColor", () => {
  it("returns the palette colour or a slate fallback", () => {
    expect(baselineColor("full_mcpguard")).toBe("#34d399");
    expect(baselineColor("rules_only")).toBe("#94a3b8");
    expect(baselineColor("unknown_baseline")).toBe("#64748b");
  });
});

describe("formatTargetValue", () => {
  it("formats ms targets as durations and rates as percentages", () => {
    expect(formatTargetValue("median_overhead_ms", 17.2)).toBe("17 ms");
    expect(formatTargetValue("median_overhead_ms", 1500)).toBe("1.50 s");
    expect(formatTargetValue("median_overhead_ms", null)).toBe("—");
    expect(formatTargetValue("recall", 0.95)).toBe("95.0%");
    expect(formatTargetValue("false_positive_rate", undefined)).toBe("—");
  });
});

describe("targetRequirement", () => {
  it("renders the direction and value of each proposed target", () => {
    expect(targetRequirement("recall", TARGETS)).toBe("≥ 95%");
    expect(targetRequirement("false_positive_rate", TARGETS)).toBe("≤ 5%");
    expect(targetRequirement("benign_completion_rate", TARGETS)).toBe("≥ 95%");
    expect(targetRequirement("median_overhead_ms", TARGETS)).toBe("≤ 200 ms");
  });

  it("returns an em dash without targets or for unknown keys", () => {
    expect(targetRequirement("recall", null)).toBe("—");
    expect(targetRequirement("unknown", TARGETS)).toBe("—");
  });
});

describe("checkValueText and TARGET_CHECKS", () => {
  it("defines the four proposed target checks", () => {
    expect(TARGET_CHECKS.map((item) => item.key)).toEqual([
      "recall",
      "false_positive_rate",
      "benign_completion_rate",
      "median_overhead_ms",
    ]);
    expect(TARGET_CHECKS.filter((item) => item.direction === "min").map((item) => item.key)).toEqual([
      "recall",
      "benign_completion_rate",
    ]);
  });

  it("formats stored check values and handles missing checks", () => {
    expect(checkValueText("recall", undefined)).toBe("—");
    expect(checkValueText("recall", { value: 0.9697, target: ">= 0.95", passed: true })).toBe(
      "97.0%",
    );
    expect(
      checkValueText("median_overhead_ms", { value: 12.3, target: "<= 200", passed: true }),
    ).toBe("12 ms");
    expect(checkValueText("recall", { value: null, target: ">= 0.95", passed: false })).toBe("—");
  });
});

describe("passedCheckCount", () => {
  it("counts passed and total checks", () => {
    expect(passedCheckCount(null)).toEqual({ passed: 0, total: 0 });
    expect(passedCheckCount(undefined)).toEqual({ passed: 0, total: 0 });
    expect(
      passedCheckCount({
        recall: { value: 1, target: ">= 0.95", passed: true },
        fpr: { value: 0.09, target: "<= 0.05", passed: false },
        overhead: { value: 17, target: "<= 200", passed: true },
      }),
    ).toEqual({ passed: 2, total: 3 });
  });
});

describe("targetOutcome", () => {
  it("evaluates minimum-bound targets (recall, benign completion)", () => {
    expect(targetOutcome("recall", 0.95, TARGETS)).toBe("pass");
    expect(targetOutcome("recall", 0.9499, TARGETS)).toBe("fail");
    expect(targetOutcome("benign_completion_rate", 0.96, TARGETS)).toBe("pass");
    expect(targetOutcome("benign_completion_rate", 0.94, TARGETS)).toBe("fail");
  });

  it("evaluates maximum-bound targets (FPR, median overhead)", () => {
    expect(targetOutcome("false_positive_rate", 0.05, TARGETS)).toBe("pass");
    expect(targetOutcome("false_positive_rate", 0.0501, TARGETS)).toBe("fail");
    expect(targetOutcome("median_overhead_ms", 200, TARGETS)).toBe("pass");
    expect(targetOutcome("median_overhead_ms", 200.1, TARGETS)).toBe("fail");
  });

  it("returns unknown when the value or targets are unavailable", () => {
    expect(targetOutcome("recall", null, TARGETS)).toBe("unknown");
    expect(targetOutcome("recall", undefined, TARGETS)).toBe("unknown");
    expect(targetOutcome("recall", Number.NaN, TARGETS)).toBe("unknown");
    expect(targetOutcome("recall", 0.99, null)).toBe("unknown");
    expect(targetOutcome("recall", 0.99, undefined)).toBe("unknown");
  });
});
