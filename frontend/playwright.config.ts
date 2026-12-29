import { defineConfig, devices } from "@playwright/test";

/**
 * End-to-end tests run against the production Next.js server (`next build` first).
 * Dashboard flows mock only the browser-facing `/api/proxy/*` boundary; routing,
 * the session gate and server rendering are exercised for real.
 *
 * Environment overrides:
 *  - PLAYWRIGHT_BASE_URL   test an already running server (skips the webServer)
 *  - PLAYWRIGHT_PORT       port for the managed server (default 3100)
 *  - PLAYWRIGHT_CHANNEL    local browser channel, e.g. `msedge` or `chrome`
 *  - PLAYWRIGHT_OUTPUT_DIR / PLAYWRIGHT_REPORT_DIR   artifact locations
 */
const port = Number(process.env.PLAYWRIGHT_PORT || 3100);
const baseURL = process.env.PLAYWRIGHT_BASE_URL || `http://127.0.0.1:${port}`;
const channel = process.env.PLAYWRIGHT_CHANNEL || undefined;
const isCI = Boolean(process.env.CI);

export default defineConfig({
  testDir: "./e2e",
  outputDir: process.env.PLAYWRIGHT_OUTPUT_DIR || "test-results",
  fullyParallel: false,
  workers: 1,
  forbidOnly: isCI,
  retries: isCI ? 1 : 0,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: isCI
    ? [
        ["list"],
        ["html", { outputFolder: process.env.PLAYWRIGHT_REPORT_DIR || "playwright-report", open: "never" }],
      ]
    : [["list"]],
  use: {
    baseURL,
    locale: "en-US",
    timezoneId: "UTC",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "off",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1440, height: 1000 },
        ...(channel ? { channel } : {}),
      },
    },
  ],
  webServer: process.env.PLAYWRIGHT_BASE_URL
    ? undefined
    : {
        command: `npm run start -- -p ${port} -H 127.0.0.1`,
        url: `${baseURL}/login`,
        reuseExistingServer: !isCI,
        timeout: 120_000,
      },
});
