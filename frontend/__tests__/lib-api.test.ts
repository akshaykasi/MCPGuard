import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, queryString } from "@/lib/api";
import { makeHealth, makeOverview, makeRunDetail } from "./helpers/fixtures";

interface MockResponseInit {
  status?: number;
  contentType?: string | null;
  headers?: Record<string, string>;
}

function mockResponse(payload: unknown, init: MockResponseInit = {}): Response {
  const status = init.status ?? 200;
  const headers = new Headers(init.headers || {});
  const contentType = init.contentType === undefined ? "application/json" : init.contentType;
  if (contentType && !headers.has("content-type")) {
    headers.set("content-type", contentType);
  }
  return {
    ok: status >= 200 && status < 300,
    status,
    headers,
    json: async () => payload,
    text: async () => (typeof payload === "string" ? payload : JSON.stringify(payload)),
    blob: async () => new Blob([typeof payload === "string" ? payload : JSON.stringify(payload)]),
  } as unknown as Response;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("queryString", () => {
  it("returns an empty string when there are no usable entries", () => {
    expect(queryString({})).toBe("");
    expect(queryString({ a: undefined, b: null, c: "" })).toBe("");
  });

  it("skips empty values but keeps zero and false", () => {
    expect(queryString({ a: 0, b: false, c: undefined })).toBe("?a=0&b=false");
  });

  it("encodes values", () => {
    expect(queryString({ q: "hello world", limit: 10 })).toBe("?q=hello+world&limit=10");
  });
});

describe("ApiError", () => {
  it("carries message, status and details", () => {
    const error = new ApiError("Forbidden", 403, { detail: "Forbidden" });
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe("ApiError");
    expect(error.message).toBe("Forbidden");
    expect(error.status).toBe(403);
    expect(error.details).toEqual({ detail: "Forbidden" });
  });
});

describe("request behaviour via api.evaluations", () => {
  it("calls the canonical proxy URL with session credentials", async () => {
    const payload = makeOverview();
    const fetchMock = vi.fn(async (_input: string, _init?: RequestInit) => mockResponse(payload));
    vi.stubGlobal("fetch", fetchMock);

    const result = await api.evaluations.overview();
    expect(result).toEqual(payload);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/proxy/evaluations/overview?split=test");
    expect(init.credentials).toBe("include");
    expect(init.cache).toBe("no-store");
    const headers = init.headers as Headers;
    expect(headers.get("accept")).toBe("application/json");
    expect(headers.get("content-type")).toBeNull();
  });

  it("passes the selected split", async () => {
    const fetchMock = vi.fn(async (_input: string, _init?: RequestInit) =>
      mockResponse(makeOverview({ split: "all" })),
    );
    vi.stubGlobal("fetch", fetchMock);
    await api.evaluations.overview("all");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/proxy/evaluations/overview?split=all");
  });

  it("serialises POST bodies as JSON", async () => {
    const fetchMock = vi.fn(async (_input: string, _init?: RequestInit) => mockResponse({ runs: [] }));
    vi.stubGlobal("fetch", fetchMock);
    await api.evaluations.run({ split: "validation", baselines: ["rules_only"] });
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/proxy/evaluations/runs");
    expect(init.method).toBe("POST");
    expect((init.headers as Headers).get("content-type")).toBe("application/json");
    expect(JSON.parse(String(init.body))).toEqual({
      split: "validation",
      baselines: ["rules_only"],
    });
  });

  it("fetches run details and dataset pages", async () => {
    const detail = makeRunDetail();
    const fetchMock = vi.fn(async (_input: string, _init?: RequestInit) => mockResponse(detail));
    vi.stubGlobal("fetch", fetchMock);
    await api.evaluations.runDetail("run-1");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/proxy/evaluations/runs/run-1");

    fetchMock.mockClear();
    await api.evaluations.dataset({ split: "test", limit: 25, offset: 50 });
    expect(fetchMock.mock.calls[0][0]).toBe(
      "/api/proxy/evaluations/dataset?split=test&limit=25&offset=50",
    );
  });

  it("lists runs with filters", async () => {
    const fetchMock = vi.fn(async (_input: string, _init?: RequestInit) =>
      mockResponse({ items: [], total: 0, limit: 10, offset: 0, baseline_order: [], data_origin: "evaluation" }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await api.evaluations.runs({ split: "test", baseline: "full_mcpguard", limit: 10, offset: 0 });
    expect(fetchMock.mock.calls[0][0]).toBe(
      "/api/proxy/evaluations/runs?split=test&baseline=full_mcpguard&limit=10&offset=0",
    );
  });
});

describe("error handling", () => {
  it("extracts string and structured detail messages", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        mockResponse({ detail: "Evaluation run not found." }, { status: 404 }),
      )
      .mockResolvedValueOnce(
        mockResponse(
          { detail: { message: "Validation failed.", errors: ["split is required"] } },
          { status: 422 },
        ),
      )
      .mockResolvedValueOnce(mockResponse("plain failure", { status: 500, contentType: "text/plain" }));
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.evaluations.runDetail("missing")).rejects.toMatchObject({
      name: "ApiError",
      status: 404,
      message: "Evaluation run not found.",
    });
    await expect(api.evaluations.run({ split: "test" })).rejects.toMatchObject({
      status: 422,
      message: "Validation failed. split is required",
    });
    await expect(api.health()).rejects.toMatchObject({
      status: 500,
      message: "Request failed with status 500.",
    });
  });

  it("dispatches the unauthorized event on 401", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => mockResponse({ detail: "Not authenticated." }, { status: 401 })),
    );
    const listener = vi.fn();
    window.addEventListener("mcpguard:unauthorized", listener);
    try {
      await expect(api.health()).rejects.toMatchObject({ status: 401 });
      expect(listener).toHaveBeenCalledTimes(1);
    } finally {
      window.removeEventListener("mcpguard:unauthorized", listener);
    }
  });

  it("returns the real health payload when the API responds", async () => {
    const health = makeHealth();
    vi.stubGlobal("fetch", vi.fn(async () => mockResponse(health)));
    await expect(api.health()).resolves.toEqual(health);
  });
});

describe("download exports", () => {
  it("downloads a run export and reads filename and row metadata", async () => {
    const fetchMock = vi.fn(async (_input: string, _init?: RequestInit) =>
      mockResponse('{"exported":true}', {
        contentType: "application/json",
        headers: {
          "content-disposition": 'attachment; filename="run-1-export.json"',
          "x-mcpguard-export-rows": "33",
          "x-mcpguard-data-origin": "evaluation",
        },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const createObjectURL = vi.fn(() => "blob:mock-url");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createObjectURL });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: revokeObjectURL });
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => undefined);

    const result = await api.evaluations.exportRun("run-1", "json");

    expect(fetchMock.mock.calls[0][0]).toBe(
      "/api/proxy/evaluations/runs/run-1/export?format=json",
    );
    expect(result).toEqual({
      filename: "run-1-export.json",
      rows: 33,
      truncated: false,
      dataOrigin: "evaluation",
      reportType: null,
      reportFormat: null,
    });
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:mock-url");
  });

  it("falls back to a generated filename and surfaces export errors", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(mockResponse("a,b\n1,2", { contentType: "text/csv" }))
      .mockResolvedValueOnce(mockResponse({ detail: "Export forbidden." }, { status: 403 }));
    vi.stubGlobal("fetch", fetchMock);
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      value: vi.fn(() => "blob:mock"),
    });
    Object.defineProperty(URL, "revokeObjectURL", { configurable: true, value: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);

    const ok = await api.evaluations.exportRun("run-2", "markdown");
    expect(fetchMock.mock.calls[0][0]).toBe(
      "/api/proxy/evaluations/runs/run-2/export?format=markdown",
    );
    expect(ok.filename).toBe("mcpguard-evaluation-run.markdown");
    expect(ok.rows).toBeNull();
    expect(ok.truncated).toBe(false);

    await expect(api.evaluations.exportRun("run-3", "csv")).rejects.toMatchObject({
      status: 403,
      message: "Export forbidden.",
    });
  });
});
