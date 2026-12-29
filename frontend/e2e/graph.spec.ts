import { expect, test, type Page } from "@playwright/test";
import { mockBackend, signInAs, type MockBackend } from "./support/backend";
import {
  GRAPH_EVENT_ID,
  GRAPH_SERVER_ID,
  GRAPH_THREAT_ID,
  GRAPH_TOOL_ID,
  makeNeo4jReadyStatus,
} from "./support/fixtures";

function cardByHeading(page: Page, heading: string) {
  return page
    .locator("div.panel")
    .filter({ has: page.getByRole("heading", { name: heading, exact: true }) });
}

function kpiCard(page: Page, label: string) {
  return page.locator("div.panel.panel-hover").filter({ has: page.getByText(label, { exact: true }) });
}

test.describe("Threat intelligence graph", () => {
  let backend: MockBackend;

  test.beforeEach(async ({ page, baseURL }) => {
    await signInAs(page, baseURL, "analyst");
    backend = await mockBackend(page, { role: "analyst" });
  });

  test("loads projection KPIs, renders the graph canvas and inspects a suspicious path event", async ({
    page,
  }) => {
    await page.goto("/graph");
    await expect(
      page.getByRole("heading", { level: 1, name: "Threat intelligence graph" }),
    ).toBeVisible();

    await expect(kpiCard(page, "Graph nodes")).toContainText(
      "1 clients · 1 tools · 1 servers · 1 threats",
    );
    await expect(kpiCard(page, "Graph edges")).toContainText("2 invoked · 1 hosted · 1 triggered");
    await expect(kpiCard(page, "Events projected")).toContainText(
      "source filter: all · newest 300 events",
    );
    await expect(kpiCard(page, "Flagged events")).toContainText(
      "blocked, approval-required or 60+ risk events in the projection",
    );
    expect(backend.calls).toContain("GET /graph?limit=300");

    // Four nodes and three aggregated flow edges: the two invocations merge into one edge.
    await expect(page.locator(".react-flow__node")).toHaveCount(4);
    await expect(page.locator(".react-flow__node").filter({ hasText: "Docs Bot" })).toBeVisible();
    await expect(
      page.locator(".react-flow__node").filter({ hasText: "Document Server" }),
    ).toBeVisible();
    await expect(page.locator(".react-flow__edge")).toHaveCount(3);

    const pathsCard = cardByHeading(page, "Suspicious paths");
    await expect(pathsCard.getByText("1 path", { exact: true })).toBeVisible();
    const pathRow = pathsCard.locator("tbody tr").first();
    await expect(pathRow).toContainText("Docs Bot");
    await expect(pathRow).toContainText("docs__search");
    await expect(pathRow).toContainText("Prompt Injection");
    await expect(pathRow).toContainText("block");

    await pathRow.getByRole("button", { name: "Inspect" }).click();
    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("heading", { name: "Request evidence", exact: true }),
    ).toBeVisible();
    expect(backend.calls).toContain(`GET /events/${GRAPH_EVENT_ID}`);
    await expect(dialog).toContainText("DET-001");
    await expect(dialog).toContainText("Direct instruction override");
    await expect(dialog).toContainText("req-e2e-001");
    await expect(dialog).toContainText("docs-bot");
    await dialog.getByRole("button", { name: "Close" }).last().click();
    await expect(dialog).toBeHidden();
  });

  test("selects canvas nodes, navigates neighbors and returns to the riskiest nodes panel", async ({
    page,
  }) => {
    await page.goto("/graph");
    await expect(page.locator(".react-flow__node")).toHaveCount(4);

    await page.locator(".react-flow__node").filter({ hasText: "Prompt Injection" }).click();
    const inspector = cardByHeading(page, "Node inspector");
    await expect(inspector).toBeVisible();
    await expect
      .poll(() => backend.calls)
      .toContain("GET /graph/nodes/threat%3Aprompt_injection?limit=300");
    await expect(inspector).toContainText(GRAPH_THREAT_ID);
    await expect(inspector).toContainText("Threat category");
    await expect(inspector).toContainText("prompt_injection");
    await expect(inspector).toContainText("Severity");
    await expect(inspector).toContainText("Rule IDs");
    await expect(inspector).toContainText("DET-001");
    await expect(inspector).toContainText("Neighbors (1)");
    await expect(inspector).toContainText("Outgoing edges (0)");
    await expect(inspector).toContainText("No outgoing edges in the projection.");
    await expect(inspector).toContainText("Incoming edges (1)");

    // The neighbor chip (not the edge list button) navigates to the connected tool node.
    await inspector.getByRole("button", { name: "docs__search", exact: true }).click();
    await expect
      .poll(() => backend.calls)
      .toContain("GET /graph/nodes/tool%3Adocs__search?limit=300");
    const toolInspector = cardByHeading(page, "Node inspector");
    await expect(toolInspector).toContainText(GRAPH_TOOL_ID);
    await expect(toolInspector).toContainText("Outgoing edges (2)");
    await expect(toolInspector).toContainText("Incoming edges (2)");
    await expect(toolInspector).toContainText("Neighbors (3)");

    await toolInspector.getByRole("button", { name: "Back to riskiest nodes" }).click();
    await expect(inspector).toHaveCount(0);
    const riskiest = cardByHeading(page, "Riskiest nodes");
    await expect(riskiest).toBeVisible();

    await riskiest.getByRole("button", { name: /Document Server/ }).click();
    const serverInspector = cardByHeading(page, "Node inspector");
    await expect(serverInspector).toContainText(GRAPH_SERVER_ID);
    await expect(serverInspector).toContainText("Server slug");
    await expect(serverInspector).toContainText("Trust status");
    await expect(serverInspector).toContainText("trusted");
  });

  test("re-queries the projection on filter changes, runs a dry-run analysis and explains unavailable Neo4j", async ({
    page,
  }) => {
    await page.goto("/graph");
    await expect(page.locator(".react-flow__node")).toHaveCount(4);

    await page.locator("#graph-origin-filter").selectOption("live");
    await expect.poll(() => backend.calls).toContain("GET /graph?limit=300&data_origin=live");
    await expect(kpiCard(page, "Events projected")).toContainText(
      "source filter: live · newest 300 events",
    );

    await page.locator("#graph-limit").selectOption("100");
    await expect.poll(() => backend.calls).toContain("GET /graph?limit=100&data_origin=live");
    await expect(kpiCard(page, "Events projected")).toContainText(
      "source filter: live · newest 100 events",
    );
    await expect(page.locator(".react-flow__node")).toHaveCount(4);

    const analyzeCard = cardByHeading(page, "Dry-run graph analysis");
    const analyzeSubmit = analyzeCard.getByRole("button", { name: "Run dry-run analysis" });
    await analyzeSubmit.click();
    await expect(analyzeCard.getByText("Analysis not completed")).toBeVisible();
    await expect(analyzeCard.getByText(/Enter a registered tool name/)).toBeVisible();
    expect(backend.posted.filter((request) => request.path === "/graph/analyze")).toHaveLength(0);

    await page.locator("#graph-analyze-tool").fill("docs__search");
    await analyzeSubmit.click();
    await expect
      .poll(() => backend.posted.filter((request) => request.path === "/graph/analyze"))
      .toEqual([
        {
          method: "POST",
          path: "/graph/analyze",
          body: { tool_name: "docs__search", arguments: {} },
        },
      ]);
    await expect(analyzeCard.getByText("Dry-run preview")).toBeVisible();
    await expect(analyzeCard.getByText("persisted: false", { exact: true })).toBeVisible();
    await expect(analyzeCard.getByText("Findings (1)")).toBeVisible();
    await expect(analyzeCard.getByText("GRP-003", { exact: true }).first()).toBeVisible();
    await expect(analyzeCard).toContainText("Risk breakdown · total 68 (high)");

    const neo4jCard = cardByHeading(page, "Neo4j synchronisation");
    await expect(neo4jCard).toContainText("configured: false");
    await expect(neo4jCard).toContainText("driver: false");
    await expect(neo4jCard).toContainText("ready: false");
    await expect(neo4jCard.getByText("Sync unavailable")).toBeVisible();
    await expect(neo4jCard).toContainText("Neo4j is not configured in this deployment.");

    await neo4jCard.getByRole("button", { name: "Recheck status" }).click();
    await expect.poll(() => backend.calls).toContain("GET /graph/neo4j/status");
    await expect(neo4jCard).toContainText("Requires policies:write (administrator).");
    await expect(neo4jCard.getByRole("button", { name: "Sync graph to Neo4j" })).toBeDisabled();
  });

  test("administrator must recheck readiness and confirm before syncing the graph to Neo4j", async ({
    page,
    baseURL,
  }) => {
    await signInAs(page, baseURL, "admin");
    backend = await mockBackend(page, { role: "admin" });

    await page.goto("/graph");
    const neo4jCard = cardByHeading(page, "Neo4j synchronisation");
    await expect(neo4jCard).toContainText("ready: false");
    await expect(neo4jCard.getByRole("button", { name: "Sync graph to Neo4j" })).toBeDisabled();
    await expect(neo4jCard).toContainText("Disabled until Neo4j reports ready: true.");

    // Report a configured environment on the explicit status recheck only.
    let statusChecks = 0;
    await page.route(/\/api\/proxy\/graph\/neo4j\/status$/, (route) => {
      statusChecks += 1;
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(makeNeo4jReadyStatus()),
      });
    });
    await neo4jCard.getByRole("button", { name: "Recheck status" }).click();
    await expect.poll(() => statusChecks).toBe(1);
    await expect(neo4jCard).toContainText("Neo4j configuration present");
    await expect(neo4jCard).toContainText("configured: true");
    await expect(neo4jCard).toContainText("driver: true");
    await expect(neo4jCard).toContainText("ready: true");
    await expect(neo4jCard).toContainText("A confirmation dialog is shown before writing.");
    const syncButton = neo4jCard.getByRole("button", { name: "Sync graph to Neo4j" });
    await expect(syncButton).toBeEnabled();

    await syncButton.click();
    const confirm = page.getByRole("dialog");
    await expect(
      confirm.getByRole("heading", { name: "Sync graph projection to Neo4j?", exact: true }),
    ).toBeVisible();
    await expect(confirm).toContainText("graph.sync");
    await expect(confirm).toContainText("300 recent events");
    await confirm.getByRole("button", { name: "Sync now" }).click();

    await expect(confirm).toBeHidden();
    await expect
      .poll(() => backend.posted)
      .toContainEqual({ method: "POST", path: "/graph/sync", body: null });
    expect(backend.calls).toContain("POST /graph/sync?limit=300");

    await expect(neo4jCard.getByText("Last sync completed")).toBeVisible();
    await expect(neo4jCard).toContainText("synced: true");
    await expect(neo4jCard).toContainText("Nodes written");
    await expect(neo4jCard).toContainText("Edges written");
    await expect(neo4jCard).toContainText("graph.sync");
  });
});
