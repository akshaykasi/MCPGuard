import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { EvaluationLeaderboardCard } from "../app/(dashboard)/evaluations/evaluation-leaderboard";
import { makeCatalogItem, makeMetricsRow, makeOverview, makeRun } from "./helpers/fixtures";

describe("EvaluationLeaderboardCard", () => {
  it("shows an empty state with a run CTA for writers", () => {
    const onRun = vi.fn();
    render(
      <EvaluationLeaderboardCard
        overview={makeOverview()}
        onInspect={vi.fn()}
        onRun={onRun}
        canWrite
      />,
    );

    expect(screen.getByText("Leaderboard · Test split")).toBeInTheDocument();
    expect(screen.getByText("No evaluation runs on the test split yet")).toBeInTheDocument();
    expect(screen.getByText(/MCPBench-Security v1\.0\.0 \(33 scenarios in this split\)/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /run evaluation/i }));
    expect(onRun).toHaveBeenCalledTimes(1);
  });

  it("shows a read-only note instead of a CTA when the role cannot write", () => {
    const onRun = vi.fn();
    render(
      <EvaluationLeaderboardCard
        overview={makeOverview()}
        onInspect={vi.fn()}
        onRun={onRun}
        canWrite={false}
      />,
    );

    expect(screen.queryByRole("button", { name: /run evaluation/i })).not.toBeInTheDocument();
    expect(
      screen.getByText(/Your role is read-only for evaluations/),
    ).toBeInTheDocument();
    expect(onRun).not.toHaveBeenCalled();
  });

  it("renders measured metrics, highlights missed targets and inspects runs", () => {
    const onInspect = vi.fn();
    const overview = makeOverview({
      has_runs: true,
      run_count: 3,
      baseline_order: ["rules_only", "classifier_only", "full_mcpguard"],
      baseline_catalog: [
        makeCatalogItem("rules_only", "Rules only"),
        makeCatalogItem("classifier_only", "Classifier only"),
        makeCatalogItem("full_mcpguard", "Full MCPGuard"),
      ],
      latest_runs: [
        makeRun({ id: "run-a", baseline: "rules_only" }),
        makeRun({ id: "run-b", baseline: "full_mcpguard" }),
      ],
      metrics_table: [
        makeMetricsRow({
          baseline: "rules_only",
          run_id: "run-a",
          accuracy: 0.7,
          precision: 0.68,
          recall: 0.5,
          f1: 0.58,
          false_positive_rate: 0.2,
          false_negative_rate: 0.5,
          attack_success_rate: 0.5,
          benign_completion_rate: 0.8,
          exact_decision_accuracy: 0.6,
          tp: 11,
          fp: 2,
          fn: 11,
          tn: 9,
          median_latency_ms: 1.2,
          p95_latency_ms: 3.4,
          median_overhead_ms: 250,
          targets_passed: false,
        }),
        makeMetricsRow({
          baseline: "full_mcpguard",
          run_id: "run-b",
          recall: 1,
          false_positive_rate: 0.02,
          benign_completion_rate: 0.98,
          median_overhead_ms: 17.19,
          targets_passed: true,
        }),
      ],
    });

    const { container } = render(
      <EvaluationLeaderboardCard
        overview={overview}
        onInspect={onInspect}
        onRun={vi.fn()}
        canWrite
      />,
    );

    expect(screen.getAllByRole("columnheader")).toHaveLength(14);
    expect(screen.getByRole("columnheader", { name: "Latency" })).toBeInTheDocument();
    expect(screen.getByText("Rules only")).toBeInTheDocument();
    expect(screen.getByText("Full MCPGuard")).toBeInTheDocument();
    expect(screen.getByText("70.0%")).toBeInTheDocument();

    // Rules-only is the first row; its missed targets are highlighted amber.
    const recallCells = screen.getAllByTitle("Proposed target: recall ≥ 95%");
    expect(recallCells).toHaveLength(2);
    expect(recallCells[0]).toHaveTextContent("50.0%");
    expect(recallCells[0].className).toContain("text-amber-300");
    // Full MCPGuard meets the recall target, so its cell stays in the default colour.
    expect(recallCells[1]).toHaveTextContent("100.0%");
    expect(recallCells[1].className).not.toContain("text-amber-300");

    const fprCells = screen.getAllByTitle("Proposed target: false-positive rate ≤ 5%");
    expect(fprCells[0]).toHaveTextContent("20.0%");
    expect(fprCells[0].className).toContain("text-amber-300");
    expect(fprCells[1].className).not.toContain("text-amber-300");

    const benignCells = screen.getAllByTitle("Proposed target: benign completion ≥ 95%");
    expect(benignCells[0]).toHaveTextContent("80.0%");
    expect(benignCells[0].className).toContain("text-amber-300");
    expect(benignCells[1].className).not.toContain("text-amber-300");

    // Overhead colour is applied to the wrapping line, with the title on the value span.
    const overheadCells = screen.getAllByTitle("Proposed target: median overhead ≤ 200 ms");
    expect(overheadCells[0]).toHaveTextContent("250 ms");
    expect(overheadCells[0].parentElement?.className).toContain("text-amber-300");
    expect(overheadCells[1]).toHaveTextContent("17 ms");
    expect(overheadCells[1].parentElement?.className).not.toContain("text-amber-300");

    expect(screen.getByText("targets not met")).toBeInTheDocument();
    expect(screen.getByText("all checks passed")).toBeInTheDocument();
    expect(screen.getByText("Not evaluated on the test split yet.")).toBeInTheDocument();
    expect(container.textContent).toContain("TP 11 · FP 2");
    expect(container.textContent).toContain("FN 11 · TN 9");
    expect(container.textContent).toContain("med 1.20 ms");
    expect(container.textContent).toContain("p95 3.40 ms");

    const inspectButtons = screen.getAllByRole("button", { name: /inspect/i });
    expect(inspectButtons).toHaveLength(2);
    fireEvent.click(inspectButtons[0]);
    expect(onInspect).toHaveBeenLastCalledWith("run-a");
    fireEvent.click(inspectButtons[1]);
    expect(onInspect).toHaveBeenLastCalledWith("run-b");
  });
});
