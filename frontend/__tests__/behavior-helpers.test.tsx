import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import type { BehaviorProfile, BehaviorTrainResultItem } from "@/lib/types";
import {
  AnomalyMeter,
  assessmentDrivers,
  describeTrainResult,
  DriverChips,
  fixed,
  formatFeatureName,
  parseDrivers,
} from "../app/(dashboard)/behavior/behavior-helpers";

function makeProfile(status: string): BehaviorProfile {
  return {
    id: "profile-1",
    subject_type: "client",
    subject_id: "client-1",
    subject_name: "Demo client",
    status,
    model_version_id: null,
    sample_count: 0,
    feature_names: ["calls_per_hour"],
    feature_stats: {},
    drift_detected: false,
    drift_score: null,
    drift_reason: null,
    recent_anomaly_mean: null,
    recent_flag_rate: null,
    baseline_started_at: null,
    baseline_ended_at: null,
    last_trained_at: null,
    last_scored_at: null,
    created_at: null,
    updated_at: null,
  };
}

describe("fixed", () => {
  it("formats finite numbers and returns an em dash otherwise", () => {
    expect(fixed(1.234, 2)).toBe("1.23");
    expect(fixed(1, 3)).toBe("1.000");
    expect(fixed(null)).toBe("—");
    expect(fixed(undefined)).toBe("—");
    expect(fixed(Number.NaN)).toBe("—");
    expect(fixed(Number.POSITIVE_INFINITY)).toBe("—");
  });
});

describe("formatFeatureName", () => {
  it("replaces underscores with spaces", () => {
    expect(formatFeatureName("calls_per_hour")).toBe("calls per hour");
    expect(formatFeatureName("unique_tools")).toBe("unique tools");
  });
});

describe("parseDrivers", () => {
  it("returns an empty array for missing or invalid input", () => {
    expect(parseDrivers(null)).toEqual([]);
    expect(parseDrivers(undefined)).toEqual([]);
    expect(parseDrivers("not-an-array" as unknown as Array<Record<string, unknown>>)).toEqual([]);
  });

  it("keeps well-formed drivers and drops entries without a feature name", () => {
    const drivers = parseDrivers([
      {
        feature: "calls_per_hour",
        value: 40,
        baseline_median: 6,
        baseline_p05: 2,
        baseline_p95: 12,
        standardized_deviation: 2.5,
        direction: "above_baseline",
      },
      { feature: "", value: 1 },
      { value: 2 },
      null as unknown as Record<string, unknown>,
      {
        feature: "sensitive_ratio",
        value: "not-a-number",
        baseline_median: null,
        standardized_deviation: Number.NaN,
        direction: "sideways",
      },
    ]);
    expect(drivers).toEqual([
      {
        feature: "calls_per_hour",
        value: 40,
        baseline_median: 6,
        baseline_p05: 2,
        baseline_p95: 12,
        standardized_deviation: 2.5,
        direction: "above_baseline",
      },
      {
        feature: "sensitive_ratio",
        value: null,
        baseline_median: null,
        baseline_p05: null,
        baseline_p95: null,
        standardized_deviation: null,
        direction: "unknown",
      },
    ]);
  });

  it("accepts below-baseline directions", () => {
    const [driver] = parseDrivers([
      { feature: "unique_tools", value: 0, direction: "below_baseline" },
    ]);
    expect(driver.direction).toBe("below_baseline");
  });
});

describe("assessmentDrivers", () => {
  it("parses top_drivers from an assessment", () => {
    const drivers = assessmentDrivers({
      top_drivers: [{ feature: "calls_per_hour", value: 10, direction: "above_baseline" }],
    });
    expect(drivers).toHaveLength(1);
    expect(drivers[0].feature).toBe("calls_per_hour");
  });
});

describe("describeTrainResult", () => {
  function item(overrides: Partial<BehaviorTrainResultItem>): BehaviorTrainResultItem {
    return {
      status: "trained",
      subject_id: "client-1",
      subject_name: "Demo client",
      ...overrides,
    };
  }

  it("describes freshly trained and up-to-date results", () => {
    expect(
      describeTrainResult(
        item({ status: "trained", sample_count: 42, model_version: "iforest-v1.1.0-abc" }),
      ),
    ).toBe("Baseline fitted from 42 eligible live events as iforest-v1.1.0-abc.");
    expect(
      describeTrainResult(item({ status: "up_to_date", model_version: "iforest-v1.1.0-abc" })),
    ).toBe("Already up to date on iforest-v1.1.0-abc; the existing baseline was reused without refitting.");
    expect(describeTrainResult(item({ status: "up_to_date" }))).toBe(
      "Already up to date; the existing baseline was reused without refitting.",
    );
  });

  it("explains insufficient history without replacing an active baseline", () => {
    const active = describeTrainResult(
      item({
        status: "insufficient_events",
        sample_count: 7,
        required_samples: 20,
        profile: makeProfile("active"),
      }),
    );
    expect(active).toBe(
      "Found 7 of 20 required eligible live events in the training window. No new baseline was fitted. The existing active baseline was not replaced.",
    );

    const cold = describeTrainResult(
      item({
        status: "insufficient_events",
        sample_count: 7,
        required_samples: 20,
        profile: makeProfile("cold_start"),
      }),
    );
    expect(cold).toBe(
      "Found 7 of 20 required eligible live events in the training window. No new baseline was fitted. The profile remains in cold_start.",
    );

    const missingProfile = describeTrainResult(
      item({ status: "insufficient_events", sample_count: 0, required_samples: 20, profile: null }),
    );
    expect(missingProfile).toContain("The profile remains in cold_start.");
  });

  it("prefers error details and falls back to messages", () => {
    expect(describeTrainResult(item({ status: "error", error: "Artifact write failed." }))).toBe(
      "Artifact write failed.",
    );
    expect(describeTrainResult(item({ status: "error", message: "Backend rejected the request." }))).toBe(
      "Backend rejected the request.",
    );
    expect(describeTrainResult(item({ status: "error" }))).toBe("Training failed.");
    expect(describeTrainResult(item({ status: "other", message: "Custom message." }))).toBe(
      "Custom message.",
    );
    expect(describeTrainResult(item({ status: "other", model_version: "v9" }))).toBe(
      "Model version v9.",
    );
    expect(describeTrainResult(item({ status: "other" }))).toBe("Completed.");
  });
});

describe("DriverChips", () => {
  it("renders an explicit empty label when there are no drivers", () => {
    render(<DriverChips drivers={[]} />);
    expect(screen.getByText("no reported driver")).toBeInTheDocument();
  });

  it("limits visible drivers and shows the overflow count", () => {
    const drivers = parseDrivers([
      { feature: "calls_per_hour", value: 40, standardized_deviation: 2.5, direction: "above_baseline" },
      { feature: "error_ratio", value: 0.4, standardized_deviation: -1.5, direction: "below_baseline" },
      { feature: "unique_tools", value: 3, standardized_deviation: 0, direction: "unknown" },
    ]);
    const { container } = render(<DriverChips drivers={drivers} max={2} />);
    expect(screen.getByText(/calls per hour \+2\.5σ/)).toBeInTheDocument();
    expect(screen.getByText(/error ratio -1\.5σ/)).toBeInTheDocument();
    expect(screen.getByText("+1")).toBeInTheDocument();
    expect(container.textContent).not.toContain("unique tools");
  });
});

describe("AnomalyMeter", () => {
  it("renders the threshold markers and clamps the score width", () => {
    const { container } = render(<AnomalyMeter score={1.4} threshold={0.55} />);
    expect(container.textContent).toContain("threshold");
    expect(container.textContent).toContain("0.55");
    expect(container.textContent).toContain("high-anomaly");
    expect(container.textContent).toContain("0.85");
    const fill = container.querySelector<HTMLDivElement>(".h-full.rounded-full");
    expect(fill).not.toBeNull();
    expect(fill?.style.width).toBe("100%");
    expect(fill?.style.backgroundColor).toBe("rgb(248, 113, 113)");
  });

  it("handles unavailable scores without rendering a fill", () => {
    const { container } = render(<AnomalyMeter score={null} threshold={0.55} />);
    expect(container.querySelector<HTMLDivElement>(".h-full.rounded-full")).toBeNull();
  });
});
