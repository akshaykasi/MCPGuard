import { expect, test } from "@playwright/test";
import { SESSION_COOKIE, mockBackend } from "./support/backend";
import { USERS, makeHealth } from "./support/fixtures";

const json = (body: unknown) => ({
  status: 200,
  contentType: "application/json",
  body: JSON.stringify(body),
});

test.describe("Public surface", () => {
  test("landing page presents the real product narrative and entry links", async ({ page }) => {
    await page.route("**/api/proxy/health", (route) => route.fulfill(json(makeHealth())));
    await page.goto("/");

    await expect(page.getByRole("heading", { level: 1 })).toContainText("Control what your agents");
    await expect(page.getByRole("heading", { name: "One gateway, layered evidence" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Built to be inspected, not just trusted" })).toBeVisible();

    await expect(page.getByRole("banner").getByRole("link", { name: /sign in/i })).toHaveAttribute(
      "href",
      "/login",
    );
    await expect(page.getByRole("link", { name: /^open console$/i })).toHaveAttribute("href", "/overview");
    await expect(page.getByRole("link", { name: /evaluation lab/i })).toHaveAttribute("href", "/evaluations");

    const badge = page.getByTestId("public-health-badge");
    await expect(badge).toContainText("Gateway online");
    await expect(badge).toContainText("MCPGuard v0.1.0");
    await expect(badge).toContainText("2 servers · 7 tools · 12 events");
  });

  test("landing health badge reports an unreachable backend without inventing figures", async ({ page }) => {
    await page.route("**/api/proxy/health", (route) =>
      route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ detail: "MCPGuard API is unreachable." }),
      }),
    );
    await page.goto("/");

    await expect(page.getByText(/Health endpoint unreachable/)).toBeVisible();
    await expect(page.getByText(/MCPGuard API is unreachable\./)).toBeVisible();
    await expect(page.getByTestId("public-health-badge")).toHaveCount(0);
  });

  test("unauthenticated console routes are redirected to sign in by the session gate", async ({ page }) => {
    await page.route("**/api/proxy/**", (route) => {
      const url = route.request().url();
      if (url.endsWith("/health")) return route.fulfill(json(makeHealth()));
      return route.fulfill({
        status: 401,
        contentType: "application/json",
        body: JSON.stringify({ detail: "Not authenticated." }),
      });
    });

    await page.goto("/overview");

    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
    await expect(page.getByLabel("Email")).toBeVisible();
    await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
    await expect(page.getByText("Gateway online")).toBeVisible();
  });

  test("failed sign-in shows the API error and stays on the login page", async ({ page }) => {
    await page.route("**/api/proxy/**", (route) => {
      const url = route.request().url();
      if (url.endsWith("/health")) return route.fulfill(json(makeHealth()));
      return route.fulfill({
        status: 401,
        contentType: "application/json",
        body: JSON.stringify({ detail: "Not authenticated." }),
      });
    });
    await page.route("**/api/auth/login", (route) =>
      route.fulfill({
        status: 401,
        contentType: "application/json",
        body: JSON.stringify({ detail: "Invalid email or password." }),
      }),
    );

    await page.goto("/login");
    await page.getByLabel("Email").fill("analyst@mcpguard.local");
    await page.getByLabel("Password", { exact: true }).fill("wrong-password");
    await page.getByRole("button", { name: /open security console/i }).click();

    await expect(page.getByText("Invalid email or password.")).toBeVisible();
    await expect(page).toHaveURL(/\/login$/);
  });

  test("successful sign-in sets the session and opens the console", async ({ page }) => {
    await mockBackend(page, { role: "analyst" });
    await page.route("**/api/auth/login", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        headers: {
          "set-cookie": `${SESSION_COOKIE}=e2e-session-analyst; Path=/; HttpOnly; SameSite=Lax`,
        },
        body: JSON.stringify({ user: USERS.analyst, expires_in: 28800 }),
      }),
    );

    await page.goto("/login");
    await page.getByLabel("Email").fill("analyst@mcpguard.local");
    await page.getByLabel("Password", { exact: true }).fill("correct-horse-battery-staple");
    await page.getByRole("button", { name: /open security console/i }).click();

    await expect(page).toHaveURL(/\/overview$/);
    await expect(page.getByRole("heading", { level: 1, name: "Operational overview" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Account menu" })).toContainText("Sam Analyst");
  });

  test("signed-in visitors are sent from /login to the console", async ({ page, baseURL }) => {
    await mockBackend(page, { role: "viewer" });
    const origin = new URL(baseURL || "http://127.0.0.1:3100");
    await page.context().addCookies([
      { name: SESSION_COOKIE, value: "e2e-session-viewer", domain: origin.hostname, path: "/" },
    ]);

    await page.goto("/login");

    await expect(page).toHaveURL(/\/overview$/);
    await expect(page.getByRole("heading", { level: 1, name: "Operational overview" })).toBeVisible();
  });
});
