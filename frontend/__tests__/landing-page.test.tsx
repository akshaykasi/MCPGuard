import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { LandingPage } from "@/components/landing/landing-page";
import LandingRoute from "@/app/page";

const ORIGINAL_GITHUB_URL = process.env.NEXT_PUBLIC_GITHUB_URL;

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  if (ORIGINAL_GITHUB_URL === undefined) {
    delete process.env.NEXT_PUBLIC_GITHUB_URL;
  } else {
    process.env.NEXT_PUBLIC_GITHUB_URL = ORIGINAL_GITHUB_URL;
  }
});

function stubUnreachableHealth() {
  vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new Error("offline"))));
}

describe("LandingPage", () => {
  it("renders the public landing content with real route links and no GitHub link by default", async () => {
    stubUnreachableHealth();
    render(<LandingPage githubUrl={null} />);

    expect(
      screen.getByRole("heading", { level: 1, name: /Control what your agents can do/ }),
    ).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "One gateway, layered evidence" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "MCPBench-Security evaluation lab" })).toBeInTheDocument();

    const signInLinks = screen.getAllByRole("link", { name: /sign in/i });
    expect(signInLinks.length).toBeGreaterThan(0);
    for (const link of signInLinks) {
      expect(link).toHaveAttribute("href", "/login");
    }

    const consoleLinks = screen
      .getAllByRole("link")
      .filter((link) => link.getAttribute("href") === "/overview");
    expect(consoleLinks.length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: /open console/i })).toHaveAttribute("href", "/overview");

    expect(screen.queryByRole("link", { name: /github/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^source$/i })).not.toBeInTheDocument();

    // No fabricated benchmark numbers or public health claims: the badge reports
    // the real failed health request instead.
    expect(await screen.findByText(/Health endpoint unreachable/)).toBeInTheDocument();
  });

  it("shows GitHub links only when a safe repository URL is provided", () => {
    stubUnreachableHealth();
    render(<LandingPage githubUrl="https://github.com/example/mcpguard" />);

    const github = screen.getByRole("link", { name: /github/i });
    expect(github).toHaveAttribute("href", "https://github.com/example/mcpguard");
    expect(github).toHaveAttribute("target", "_blank");
    expect(github).toHaveAttribute("rel", "noreferrer");

    const source = screen.getByRole("link", { name: /^source$/i });
    expect(source).toHaveAttribute("href", "https://github.com/example/mcpguard");
    expect(source).toHaveAttribute("rel", "noreferrer");
  });

  it("links capability cards to the authenticated console routes", () => {
    stubUnreachableHealth();
    render(<LandingPage githubUrl={null} />);
    const capabilities = document.getElementById("capabilities");
    expect(capabilities).not.toBeNull();
    const scope = within(capabilities as HTMLElement);
    const expected: Array<[RegExp, string]> = [
      [/threat intelligence/i, "/threats"],
      [/threat graph/i, "/graph"],
      [/agent behavior/i, "/behavior"],
      [/approval queue/i, "/approvals"],
      [/investigations/i, "/incidents"],
      [/evaluation lab/i, "/evaluations"],
    ];
    for (const [name, href] of expected) {
      expect(scope.getByRole("link", { name }).getAttribute("href")).toBe(href);
    }
  });
});

describe("LandingRoute environment handling", () => {
  it("passes a valid http(s) NEXT_PUBLIC_GITHUB_URL through", () => {
    stubUnreachableHealth();
    process.env.NEXT_PUBLIC_GITHUB_URL = "https://github.com/acme/mcpguard";
    render(<LandingRoute />);
    expect(screen.getByRole("link", { name: /github/i })).toHaveAttribute(
      "href",
      "https://github.com/acme/mcpguard",
    );
  });

  it("ignores non-http(s) or malformed URLs", () => {
    stubUnreachableHealth();
    process.env.NEXT_PUBLIC_GITHUB_URL = "javascript:alert(1)";
    const { unmount } = render(<LandingRoute />);
    expect(screen.queryByRole("link", { name: /github/i })).not.toBeInTheDocument();
    unmount();

    process.env.NEXT_PUBLIC_GITHUB_URL = "not a url";
    render(<LandingRoute />);
    expect(screen.queryByRole("link", { name: /github/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /^source$/i })).not.toBeInTheDocument();
  });

  it("omits GitHub links when the variable is blank", () => {
    stubUnreachableHealth();
    process.env.NEXT_PUBLIC_GITHUB_URL = "   ";
    render(<LandingRoute />);
    expect(screen.queryByRole("link", { name: /github/i })).not.toBeInTheDocument();
  });
});
