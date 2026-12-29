import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { PublicHealthBadge } from "@/components/landing/public-health-badge";
import { makeHealth } from "./helpers/fixtures";
import { mockResponse } from "./helpers/http";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("PublicHealthBadge", () => {
  it("shows real gateway and database counts from /health", async () => {
    const fetchMock = vi.fn(async (_input: string) => mockResponse(makeHealth()));
    vi.stubGlobal("fetch", fetchMock);

    render(<PublicHealthBadge />);
    const badge = await screen.findByTestId("public-health-badge");

    expect(fetchMock.mock.calls[0][0]).toBe("/api/proxy/health");
    expect(badge).toHaveTextContent("Gateway online");
    expect(badge.textContent).toContain("MCPGuard v0.1.0");
    expect(badge.textContent).toContain("2 servers");
    expect(badge.textContent).toContain("7 tools");
    expect(badge.textContent).toContain("12 events");
    expect(badge.className).toContain("border-emerald-500/25");
  });

  it("renders a warning when the gateway is degraded and the database is unavailable", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        mockResponse(
          makeHealth({
            status: "degraded",
            database: { ok: false, error: "connection refused" },
          }),
        ),
      ),
    );

    render(<PublicHealthBadge />);
    const badge = await screen.findByTestId("public-health-badge");

    expect(badge).toHaveTextContent("Gateway degraded");
    expect(badge).toHaveTextContent("database unavailable");
    expect(badge.className).toContain("border-amber-500/25");
    expect(badge.textContent).not.toContain("servers");
  });

  it("never fabricates figures when the health endpoint is unreachable and allows retry", async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new Error("Failed to fetch"))
      .mockResolvedValueOnce(mockResponse(makeHealth()));
    vi.stubGlobal("fetch", fetchMock);

    render(<PublicHealthBadge />);
    expect(screen.getByText(/Checking gateway health/)).toBeInTheDocument();

    expect(await screen.findByText(/Health endpoint unreachable — Failed to fetch/)).toBeInTheDocument();
    expect(screen.queryByTestId("public-health-badge")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Retry health check" }));
    const badge = await screen.findByTestId("public-health-badge");
    expect(badge).toHaveTextContent("Gateway online");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("surfaces backend error messages for failed health checks", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => mockResponse({ detail: "Database unavailable." }, { status: 503 })),
    );

    render(<PublicHealthBadge />);
    expect(
      await screen.findByText("Health endpoint unreachable — Database unavailable."),
    ).toBeInTheDocument();
  });
});
