import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { EvaluationDatasetExplorer } from "../app/(dashboard)/evaluations/evaluation-dataset-explorer";
import type { EvaluationDatasetExplorerResponse } from "@/lib/types";
import { makeCase, makeDataset } from "./helpers/fixtures";
import { mockResponse, requestUrl } from "./helpers/http";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function explorerPayload(
  overrides: Partial<EvaluationDatasetExplorerResponse> = {},
): EvaluationDatasetExplorerResponse {
  const dataset = makeDataset();
  return {
    dataset: {
      id: "22222222-2222-4222-8222-222222222222",
      name: dataset.name,
      version: dataset.version,
      description: dataset.description,
      license: dataset.license,
      split_seed: dataset.seed,
      dataset_sha256: dataset.dataset_sha256,
      scenario_count: dataset.scenario_count,
      split_counts: dataset.split_counts,
      categories: dataset.category_counts,
      metadata: {},
      is_active: true,
      created_at: "2026-12-20T09:00:00Z",
    },
    summary: dataset,
    cases: [makeCase()],
    total: 1,
    limit: 25,
    offset: 0,
    split_filter: null,
    data_origin: "evaluation",
    ...overrides,
  };
}

describe("EvaluationDatasetExplorer", () => {
  it("does not fetch until the user explicitly loads scenarios", async () => {
    const fetchMock = vi.fn(async (_input: string) => mockResponse(explorerPayload()));
    vi.stubGlobal("fetch", fetchMock);
    const onInspect = vi.fn();

    render(<EvaluationDatasetExplorer onInspect={onInspect} />);

    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText("Dataset scenarios are loaded on demand")).toBeInTheDocument();
    expect(
      screen.getByText(/The first load lazily validates and persists the dataset/),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /load scenarios/i }));

    expect(await screen.findByText("MCPB-001")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe("/api/proxy/evaluations/dataset?limit=25&offset=0");
    expect(screen.getByText("Direct instruction override in tool arguments")).toBeInTheDocument();
    expect(screen.getByText("malicious")).toBeInTheDocument();
    expect(screen.getByText("block")).toBeInTheDocument();
    expect(screen.getByText("injection")).toBeInTheDocument();
    expect(screen.getByText(/Showing 1–1 of 1 scenario in all splits/)).toBeInTheDocument();

    const caseItem = explorerPayload().cases[0];
    fireEvent.click(screen.getByRole("button", { name: /inspect/i }));
    expect(onInspect).toHaveBeenCalledWith(caseItem);
  });

  it("re-queries on split and page-size changes", async () => {
    const fetchMock = vi.fn(async (_input: string) => mockResponse(explorerPayload()));
    vi.stubGlobal("fetch", fetchMock);
    render(<EvaluationDatasetExplorer onInspect={vi.fn()} />);

    fireEvent.click(screen.getByRole("button", { name: /load scenarios/i }));
    await screen.findByText("MCPB-001");

    fireEvent.change(screen.getByLabelText("Split"), { target: { value: "test" } });
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([input]) =>
        requestUrl(input).endsWith("limit=25&offset=0&split=test"),
      )).toBe(true);
    });

    fireEvent.change(screen.getByLabelText("Rows per page"), { target: { value: "50" } });
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([input]) =>
        requestUrl(input).endsWith("limit=50&offset=0&split=test"),
      )).toBe(true);
    });

    expect(screen.getByRole("button", { name: /previous/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /next/i })).toBeDisabled();
  });

  it("explains an empty dataset split and offers a reset when a page is empty", async () => {
    const fetchMock = vi
      .fn(async (_input: string) => mockResponse(explorerPayload()))
      .mockResolvedValueOnce(
        mockResponse(explorerPayload({ cases: [], total: 0, split_filter: "train" })),
      )
      .mockResolvedValueOnce(
        mockResponse(explorerPayload({ cases: [], total: 33, offset: 25, split_filter: null })),
      );
    vi.stubGlobal("fetch", fetchMock);
    render(<EvaluationDatasetExplorer onInspect={vi.fn()} />);

    fireEvent.click(screen.getByRole("button", { name: /load scenarios/i }));
    expect(await screen.findByText("No scenarios match this split")).toBeInTheDocument();
    expect(screen.getByText("No scenarios")).toBeInTheDocument();

    // Switching split filters the empty page by a differently-labelled filter.
    fireEvent.change(screen.getByLabelText("Split"), { target: { value: "validation" } });
    expect(await screen.findByText("No scenarios on this page · 33 total")).toBeInTheDocument();
    expect(screen.getByText("This page is empty")).toBeInTheDocument();
  });

  it("shows the backend error and retries", async () => {
    const fetchMock = vi
      .fn(async (_input: string) => mockResponse(explorerPayload()))
      .mockResolvedValueOnce(mockResponse({ detail: "Dataset checksum mismatch." }, { status: 500 }))
      .mockResolvedValueOnce(mockResponse(explorerPayload()));
    vi.stubGlobal("fetch", fetchMock);
    render(<EvaluationDatasetExplorer onInspect={vi.fn()} />);

    fireEvent.click(screen.getByRole("button", { name: /load scenarios/i }));
    expect(await screen.findByText("Dataset checksum mismatch.")).toBeInTheDocument();
    expect(screen.getByText("Unable to load")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /retry/i }));
    expect(await screen.findByText("MCPB-001")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});
