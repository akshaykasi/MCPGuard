import { expect, test, type Page } from "@playwright/test";
import { mockBackend, signInAs, type MockBackend } from "./support/backend";
import { DOCS_SUBJECT_ID, OPS_SUBJECT_ID } from "./support/fixtures";

function cardByHeading(page: Page, heading: string) {
  return page
    .locator("div.panel")
    .filter({ has: page.getByRole("heading", { name: heading, exact: true }) });
}

function kpiCard(page: Page, label: string) {
  return page.locator("div.panel.panel-hover").filter({ has: page.getByText(label, { exact: true }) });
}

function trainBanner(page: Page, text: string) {
  return page.locator("section[aria-live='polite']").filter({ hasText: text });
}

test.describe("Agent behavior", () => {
  let backend: MockBackend;

  test.beforeEach(async ({ page, baseURL }) => {
    await signInAs(page, baseURL, "analyst");
    backend = await mockBackend(page, { role: "analyst" });
  });

  test("renders baseline KPIs and trains all clients with a partial-result summary", async ({ page }) => {
    await page.goto("/behavior");
    await expect(page.getByRole("heading", { level: 1, name: "Agent behavior" })).toBeVisible();

    await expect(kpiCard(page, "Active baselines")).toContainText(
      "2 profiles · 1 cold start · 0 clients unprofiled",
    );
    await expect(kpiCard(page, "Assessments scored")).toContainText("mean anomaly score 0.515");
    await expect(kpiCard(page, "Flagged anomalies")).toContainText("1 in the last 24h · 0 profiles drifting");
    await expect(kpiCard(page, "Baseline model versions")).toContainText(
      "latest iforest-v1.1.0-abc123",
    );

    const subjectsCard = cardByHeading(page, "Clients & baseline eligibility");
    const docsRow = subjectsCard.getByRole("row", { name: /Docs Bot/ });
    const opsRow = subjectsCard.getByRole("row", { name: /Ops Agent/ });
    await expect(docsRow.getByRole("button", { name: "Retrain", exact: true })).toBeVisible();
    await expect(opsRow.getByRole("button", { name: "Train", exact: true })).toBeVisible();
    await expect(
      subjectsCard.getByText("2 clients · window 30 days · minimum 20 eligible events"),
    ).toBeVisible();

    await page.getByRole("button", { name: "Train all clients" }).click();
    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("heading", { name: "Train baselines for all clients", exact: true }),
    ).toBeVisible();
    await dialog.getByRole("checkbox", { name: /Force retraining/ }).check();
    await dialog.getByRole("button", { name: "Train all clients" }).click();

    await expect(dialog).toBeHidden();
    expect(backend.posted).toContainEqual({
      method: "POST",
      path: "/behavior/train",
      body: { subject_id: null, force: true },
    });

    const banner = trainBanner(page, "Training finished — some clients were skipped");
    await expect(banner).toBeVisible();
    await expect(banner).toContainText("behavior.train");
    await expect(banner).toContainText("Docs Bot");
    await expect(banner).toContainText(
      "Baseline fitted from 42 eligible live events as iforest-v1.1.0-abc123.",
    );
    await expect(banner).toContainText(
      "Found 6 of 20 required eligible live events in the training window. No new baseline was fitted.",
    );
    await expect(banner).toContainText("The profile remains in cold_start.");
    await expect(banner.getByText("trained", { exact: true }).first()).toBeVisible();
    await expect(banner.getByText("insufficient events", { exact: true }).first()).toBeVisible();

    await banner.getByRole("button", { name: "Dismiss" }).click();
    await expect(banner).toHaveCount(0);
  });

  test("per-client training sends subject_id, toggles force and reports the filtered outcome", async ({
    page,
  }) => {
    await page.goto("/behavior");
    const subjectsCard = cardByHeading(page, "Clients & baseline eligibility");
    const opsRow = subjectsCard.getByRole("row", { name: /Ops Agent/ });
    const docsRow = subjectsCard.getByRole("row", { name: /Docs Bot/ });
    await expect(opsRow).toBeVisible();

    // Ops Agent has too little eligible history; force retraining still sends the request.
    await opsRow.getByRole("button", { name: "Train", exact: true }).click();
    let dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("heading", { name: "Train baseline for Ops Agent", exact: true }),
    ).toBeVisible();
    await expect(dialog.getByText("Not enough eligible history yet")).toBeVisible();
    const forceCheckbox = dialog.getByRole("checkbox", { name: /Force retraining/ });
    await expect(forceCheckbox).not.toBeChecked();
    await expect(dialog.getByRole("button", { name: "Train baseline", exact: true })).toBeVisible();
    await forceCheckbox.check();
    const forceSubmit = dialog.getByRole("button", { name: "Force retrain baseline", exact: true });
    await expect(forceSubmit).toBeVisible();
    await forceSubmit.click();

    await expect(dialog).toBeHidden();
    expect(backend.posted).toContainEqual({
      method: "POST",
      path: "/behavior/train",
      body: { subject_id: OPS_SUBJECT_ID, force: true },
    });
    const skippedBanner = trainBanner(page, "Training finished — some clients were skipped");
    await expect(skippedBanner).toBeVisible();
    await expect(skippedBanner).toContainText("Ops Agent");
    await expect(skippedBanner).not.toContainText("Docs Bot");

    // Docs Bot already has an active baseline; plain retraining reuses it when unchanged.
    await docsRow.getByRole("button", { name: "Retrain", exact: true }).click();
    dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("heading", { name: "Train baseline for Docs Bot", exact: true }),
    ).toBeVisible();
    await expect(dialog).toContainText("This client already has an active baseline.");
    await dialog.getByRole("button", { name: "Train baseline", exact: true }).click();

    await expect(dialog).toBeHidden();
    expect(backend.posted).toContainEqual({
      method: "POST",
      path: "/behavior/train",
      body: { subject_id: DOCS_SUBJECT_ID, force: false },
    });
    const trainedBanner = trainBanner(page, "Baselines trained");
    await expect(trainedBanner).toBeVisible();
    await expect(trainedBanner).toContainText("Docs Bot");
    await expect(trainedBanner).not.toContainText("Ops Agent");
  });

  test("dry-run scoring validates input, posts once and renders the persisted:false preview", async ({
    page,
  }) => {
    await page.goto("/behavior");
    const scoreCard = cardByHeading(page, "Dry-run behavioral score");
    await expect(scoreCard).toBeVisible();
    const submit = scoreCard.getByRole("button", { name: "Run dry-run score" });
    const scorePosts = () => backend.posted.filter((request) => request.path === "/behavior/score");

    await submit.click();
    await expect(scoreCard.getByText("Dry-run score not completed")).toBeVisible();
    await expect(
      scoreCard.getByText("Select an MCP client to score as the behavioral subject."),
    ).toBeVisible();
    expect(scorePosts()).toHaveLength(0);

    await page.locator("#behavior-score-subject").selectOption(DOCS_SUBJECT_ID);
    await submit.click();
    await expect(
      scoreCard.getByText(
        "Enter a registered tool name (qualified as server__tool or the bare tool name).",
      ),
    ).toBeVisible();

    await page.locator("#behavior-score-tool").fill("docs__search");
    await page.locator("#behavior-score-arguments").fill("[1, 2]");
    await submit.click();
    await expect(
      scoreCard.getByText(/Arguments are invalid: Arguments must be a JSON object/),
    ).toBeVisible();
    expect(scorePosts()).toHaveLength(0);

    await page.locator("#behavior-score-arguments").fill('{"query": "deployment runbook"}');
    await submit.click();

    await expect.poll(scorePosts).toEqual([
      {
        method: "POST",
        path: "/behavior/score",
        body: {
          subject_id: DOCS_SUBJECT_ID,
          tool_name: "docs__search",
          arguments: { query: "deployment runbook" },
        },
      },
    ]);

    await expect(scoreCard.getByText("Dry-run preview · nothing persisted")).toBeVisible();
    await expect(scoreCard.getByText("persisted: false", { exact: true })).toBeVisible();
    await expect(scoreCard.getByText("High anomaly — approval recommended")).toBeVisible();
    await expect(scoreCard.getByText("BEH-001", { exact: true }).first()).toBeVisible();
    await expect(scoreCard).toContainText("Risk score preview · 72 (high)");
    await expect(scoreCard.getByText("Findings (1)")).toBeVisible();
    await expect(scoreCard.getByText("Top drivers (1)")).toBeVisible();
    await expect(scoreCard.getByText("Feature vector (2)")).toBeVisible();
    await expect(scoreCard.getByText("Anomaly score vs threshold")).toBeVisible();
  });

  test("filters behavioral baselines by status and inspects a profile's linked model", async ({ page }) => {
    await page.goto("/behavior");
    const profilesCard = cardByHeading(page, "Behavioral baselines");
    await expect(profilesCard.getByText("2 of 2 profiles")).toBeVisible();

    await page.locator("#behavior-profile-status").selectOption("cold_start");
    await expect.poll(() => backend.calls).toContain("GET /behavior/profiles?status=cold_start");
    await expect(profilesCard.getByRole("row", { name: /Ops Agent/ })).toBeVisible();
    await expect(profilesCard.getByRole("row", { name: /Docs Bot/ })).toHaveCount(0);
    await expect(profilesCard.getByText("1 of 1 profile · filter: cold start")).toBeVisible();

    await page.locator("#behavior-profile-status").selectOption("");
    await expect
      .poll(() => backend.calls.filter((call) => call === "GET /behavior/profiles").length)
      .toBe(2);
    await expect(profilesCard.getByText("2 of 2 profiles")).toBeVisible();
    await expect(profilesCard.getByRole("row", { name: /Docs Bot/ })).toBeVisible();

    await profilesCard.getByRole("row", { name: /Docs Bot/ }).getByRole("button", { name: "Inspect" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByRole("heading", { name: "Docs Bot", exact: true })).toBeVisible();
    expect(backend.calls).toContain(`GET /behavior/profiles/${DOCS_SUBJECT_ID}?limit=25`);
    await expect(dialog).toContainText("Behavioral baseline profile for subject");
    await expect(dialog).toContainText("no drift");
    await expect(dialog).toContainText("iforest-v1.1.0-abc123");
    await expect(dialog).toContainText("Linked model version");
    await expect(dialog).toContainText("Baseline feature statistics (2)");
    await expect(dialog).toContainText("Recent assessments (2)");
    await dialog.getByRole("button", { name: "Close", exact: true }).last().click();
    await expect(dialog).toBeHidden();
  });

  test("filters the assessment log, clears filters and opens an assessment recommendation", async ({
    page,
  }) => {
    await page.goto("/behavior");
    const assessmentsCard = cardByHeading(page, "Assessment log");
    await expect(assessmentsCard.getByText("Showing 1–2 of 2 assessments")).toBeVisible();
    await expect(assessmentsCard.locator("tbody tr")).toHaveCount(2);
    await expect(assessmentsCard.getByText("approval recommended")).toBeVisible();

    await assessmentsCard.getByRole("checkbox", { name: "Flagged anomalies only" }).check();
    await expect
      .poll(() => backend.calls)
      .toContain("GET /behavior/assessments?limit=25&offset=0&flagged_only=true");
    await expect(assessmentsCard.getByText("Showing 1–1 of 1 assessment")).toBeVisible();
    await expect(assessmentsCard.locator("tbody tr")).toHaveCount(1);

    await assessmentsCard.getByRole("button", { name: "Clear filters" }).click();
    await expect(assessmentsCard.getByText("Showing 1–2 of 2 assessments")).toBeVisible();
    await expect(assessmentsCard.locator("tbody tr")).toHaveCount(2);
    await expect(
      assessmentsCard.getByRole("checkbox", { name: "Flagged anomalies only" }),
    ).not.toBeChecked();

    await assessmentsCard.locator("tbody tr").first().getByRole("button", { name: "Inspect" }).click();
    const dialog = page.getByRole("dialog");
    await expect(
      dialog.getByRole("heading", { name: "Behavioral assessment", exact: true }),
    ).toBeVisible();
    await expect(dialog.getByText("High anomaly — human approval recommended")).toBeVisible();
    await expect(dialog).toContainText("0.910");
    await expect(dialog).toContainText("iforest-v1.1.0-abc123");
    await dialog.getByRole("button", { name: "Close", exact: true }).last().click();
    await expect(dialog).toBeHidden();
  });

  test("viewer role can read baselines and dry-run scoring but cannot train", async ({ page }) => {
    await page.unrouteAll();
    backend = await mockBackend(page, { role: "viewer" });

    await page.goto("/behavior");
    await expect(page.getByRole("heading", { level: 1, name: "Agent behavior" })).toBeVisible();
    const subjectsCard = cardByHeading(page, "Clients & baseline eligibility");
    await expect(subjectsCard.getByRole("row", { name: /Docs Bot/ })).toBeVisible();
    await expect(page.getByRole("button", { name: "Train all clients" })).toHaveCount(0);
    await expect(subjectsCard.getByText("read-only", { exact: true })).toHaveCount(2);
    const notice = subjectsCard.getByText(/Training requires/);
    await expect(notice).toContainText("behavior:write");
    await expect(subjectsCard.getByRole("button", { name: /^(Train|Retrain)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Run dry-run score" })).toBeVisible();
  });

  test("overview failure shows an error state while other sections load, then recovers on retry", async ({
    page,
  }) => {
    let attempts = 0;
    await page.route(/\/api\/proxy\/behavior\/overview$/, async (route) => {
      attempts += 1;
      if (attempts === 1) {
        await route.fulfill({
          status: 500,
          contentType: "application/json",
          body: JSON.stringify({ detail: "Overview store unavailable." }),
        });
        return;
      }
      await route.fallback();
    });

    await page.goto("/behavior");
    await expect(page.getByText("Unable to load").first()).toBeVisible();
    await expect(page.getByText(/Overview store unavailable\./).first()).toBeVisible();

    const subjectsCard = cardByHeading(page, "Clients & baseline eligibility");
    await expect(subjectsCard.getByRole("row", { name: /Docs Bot/ })).toBeVisible();

    await page.getByRole("button", { name: "Retry" }).first().click();
    await expect(kpiCard(page, "Active baselines")).toContainText(
      "2 profiles · 1 cold start · 0 clients unprofiled",
    );
    await expect.poll(() => attempts).toBe(2);
    await expect(page.getByText("Unable to load")).toHaveCount(0);
  });
});
