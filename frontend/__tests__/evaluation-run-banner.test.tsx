import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { EvaluationRunCompletedBanner } from "../app/(dashboard)/evaluations/evaluation-run-dialog";
import { makeRun, makeRunCreateResponse, makeTargetResults } from "./helpers/fixtures";

describe("EvaluationRunCompletedBanner", () => {
  it("summarises every baseline run, including missed targets", () => {
    const onDismiss = vi.fn();
    const onInspect = vi.fn();
    const response = makeRunCreateResponse({
      runs: [
        makeRun({ id: "run-rules", baseline: "rules_only" }),
        makeRun({
          id: "run-full",
          baseline: "full_mcpguard",
          config: {
            baseline: {
              name: "full_mcpguard",
              display_name: "Full MCPGuard",
              description: "Full pipeline",
              components: ["rules", "semantic", "policies"],
              uses_rules: true,
              uses_semantic: true,
              uses_policies: true,
              uses_graph: true,
              uses_behavior: true,
            },
            target_results: makeTargetResults({ all_passed: true }),
            scenario_count: 33,
          },
        }),
      ],
      baseline_order: ["rules_only", "full_mcpguard"],
    });

    const { container } = render(
      <EvaluationRunCompletedBanner
        response={response}
        onDismiss={onDismiss}
        onInspect={onInspect}
      />,
    );

    expect(
      screen.getByText("Evaluation completed · 2 baselines on test split"),
    ).toBeInTheDocument();
    expect(container.textContent).toContain("33 scenarios per baseline");
    expect(container.textContent).toContain("MCPBench-Security v1.0.0");
    expect(screen.getByText("targets not met")).toBeInTheDocument();
    expect(screen.getByText("all target checks passed")).toBeInTheDocument();
    expect(container.textContent).toContain("recall 100.0%");
    expect(container.textContent).toContain("FPR 9.1%");
    expect(container.textContent).toContain("benign 90.9%");
    expect(container.textContent).toContain("median overhead 17 ms");

    const inspectButtons = screen.getAllByRole("button", { name: /inspect run/i });
    expect(inspectButtons).toHaveLength(2);
    fireEvent.click(inspectButtons[0]);
    expect(onInspect).toHaveBeenLastCalledWith("run-rules");
    fireEvent.click(inspectButtons[1]);
    expect(onInspect).toHaveBeenLastCalledWith("run-full");

    fireEvent.click(screen.getByRole("button", { name: /dismiss/i }));
    expect(onDismiss).toHaveBeenCalledTimes(1);
  });

  it("uses singular wording for a single baseline run", () => {
    render(
      <EvaluationRunCompletedBanner
        response={makeRunCreateResponse()}
        onDismiss={vi.fn()}
        onInspect={vi.fn()}
      />,
    );
    expect(
      screen.getByText("Evaluation completed · 1 baseline on test split"),
    ).toBeInTheDocument();
  });
});
