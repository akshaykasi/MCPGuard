import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { EvaluationRunDetailDialog } from "../app/(dashboard)/evaluations/evaluation-run-detail-dialog";
import { makeRunDetail } from "./helpers/fixtures";
import { mockResponse, requestUrl, stubDownloadApis } from "./helpers/http";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function resultsSection(): HTMLElement {
  const heading = screen.getByText(/^Case results \(/);
  const section = heading.closest("section");
  if (!section) throw new Error("Results section not found");
  return section;
}

describe("EvaluationRunDetailDialog", () => {
  it("loads a persisted run, shows measured metrics and filters case results", async () => {
    const detail = makeRunDetail({ id: "run-1" });
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url === "/api/proxy/evaluations/runs/run-1") {
        return mockResponse(detail);
      }
      if (url.startsWith("/api/proxy/evaluations/runs/run-1/export")) {
        return mockResponse('{"exported":true}', {
          headers: {
            "content-disposition": 'attachment; filename="run-1-export.json"',
            "x-mcpguard-export-rows": "2",
            "x-mcpguard-data-origin": "evaluation",
          },
        });
      }
      return mockResponse({ detail: "Unexpected URL" }, { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);
    const download = stubDownloadApis();
    const onClose = vi.fn();

    render(<EvaluationRunDetailDialog runId="run-1" onClose={onClose} />);

    expect(await screen.findByText("Full MCPGuard · Test split")).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/proxy/evaluations/runs/run-1");

    // Header facts and target checks.
    expect(screen.getByText("Proposed target checks")).toBeInTheDocument();
    const targetSection = screen.getByText("Proposed target checks").closest("section");
    expect(targetSection?.textContent).toContain("targets not met");
    expect(targetSection?.textContent).toContain("100.0%");
    expect(targetSection?.textContent).toContain("Recall");
    expect(targetSection?.textContent).toContain("False-positive rate");
    expect(targetSection?.textContent).toContain("target >= 0.95");
    expect(targetSection?.textContent).toContain("target <= 0.05");
    expect(targetSection?.textContent).not.toContain("NaN");

    // Per-category table and raw JSON.
    expect(screen.getByText("Per-category metrics (1)")).toBeInTheDocument();
    expect(screen.getAllByText("Prompt Injection").length).toBeGreaterThan(0);
    expect(screen.getByText("Raw run detail (JSON) · includes config, metrics, latency and per-category aggregates")).toBeInTheDocument();

    // Case results: filter to failures, then search, then clear.
    const section = resultsSection();
    expect(section.textContent).toContain("Case results (2)");
    expect(within(section).getByText("MCPB-001")).toBeInTheDocument();
    expect(within(section).getByText("MCPB-068")).toBeInTheDocument();
    expect(within(section).getByText("malicious")).toBeInTheDocument();
    expect(within(section).getByText("benign")).toBeInTheDocument();
    expect(within(section).getByText("88.5")).toBeInTheDocument();
    expect(section.textContent).toContain("1 exact-decision failure");

    fireEvent.change(within(section).getByLabelText("Exact decision"), {
      target: { value: "failed" },
    });
    expect(within(section).queryByText("MCPB-001")).not.toBeInTheDocument();
    expect(within(section).getByText("MCPB-068")).toBeInTheDocument();
    expect(section.textContent).toContain("1 of 2");

    fireEvent.change(within(section).getByLabelText("Exact decision"), {
      target: { value: "all" },
    });
    fireEvent.change(within(section).getByLabelText("Search"), {
      target: { value: "MCPB-001" },
    });
    expect(within(section).getByText("MCPB-001")).toBeInTheDocument();
    expect(within(section).queryByText("MCPB-068")).not.toBeInTheDocument();

    fireEvent.change(within(section).getByLabelText("Search"), {
      target: { value: "does-not-exist" },
    });
    expect(within(section).getByText("No case results match these filters")).toBeInTheDocument();
    fireEvent.click(within(section).getByRole("button", { name: /clear filters/i }));
    expect(within(section).getByText("MCPB-001")).toBeInTheDocument();
    expect(within(section).getByText("MCPB-068")).toBeInTheDocument();

    // Evidence starts collapsed and expands per row.
    expect(section.textContent).not.toContain("DET-001");
    const evidenceButtons = within(section).getAllByRole("button", { name: /evidence/i });
    expect(evidenceButtons).toHaveLength(2);
    fireEvent.click(evidenceButtons[0]);
    expect(section.textContent).toContain("Stored evidence");
    expect(section.textContent).toContain("DET-001");
    expect(evidenceButtons[0]).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(evidenceButtons[0]);
    expect(section.textContent).not.toContain("DET-001");

    // Export calls the audited endpoint and reports the downloaded file.
    fireEvent.click(screen.getByRole("button", { name: "JSON" }));
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([input]) =>
        requestUrl(input as RequestInfo | URL) === "/api/proxy/evaluations/runs/run-1/export?format=json",
      )).toBe(true);
    });
    expect(await screen.findByText(/Last export:/)).toBeInTheDocument();
    expect(screen.getByText("run-1-export.json")).toBeInTheDocument();
    expect(download.click).toHaveBeenCalledTimes(1);
    expect(download.revokeObjectURL).toHaveBeenCalledTimes(1);

    const closeButtons = screen.getAllByRole("button", { name: "Close" });
    fireEvent.click(closeButtons[closeButtons.length - 1]);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("shows the backend error and retries the request", async () => {
    let calls = 0;
    const fetchMock = vi.fn(async (_input: string) => {
      calls += 1;
      if (calls === 1) {
        return mockResponse({ detail: "Evaluation run not found." }, { status: 404 });
      }
      return mockResponse(makeRunDetail({ id: "run-2" }));
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<EvaluationRunDetailDialog runId="run-2" onClose={vi.fn()} />);

    expect(await screen.findByText("Evaluation run not found.")).toBeInTheDocument();
    expect(screen.getByText("Unable to load")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /retry/i }));
    expect(await screen.findByText("Full MCPGuard · Test split")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[1][0]).toBe("/api/proxy/evaluations/runs/run-2");
  });
});
