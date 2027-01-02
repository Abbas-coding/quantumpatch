import { expect, test, type Page } from "@playwright/test";

const REPO = "https://github.com/octocat/Hello-World";
const base = {
  id: "flow-a",
  repo_url: REPO,
  status: "done",
  compliance_profile: "CNSA_2_0",
  data_shelf_life_years: 17,
  before_score: 20.1,
  after_score: null,
  metrics_json: { total_candidates: 3, false_positives: 3, confirmed_findings: 0, total_cost_usd: 0 },
  pr_url: null,
  error_message: null,
  created_at: "2026-12-30T10:00:00Z",
  updated_at: "2026-12-30T10:00:00Z",
  findings: [],
};

/** Serve one saved scan, and record what a new scan was started with. */
async function fixtures(page: Page, scan: object) {
  const started: unknown[] = [];
  await page.route("**/api/scans/flow-a", (route) => route.fulfill({ json: scan }));
  await page.route("**/api/scans", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: [scan] });
    started.push(route.request().postDataJSON());
    return route.fulfill({ json: { scan_id: "flow-b", status: "queued" } });
  });
  return started;
}

test("New scan is on every workspace page and opens in place", async ({ page }) => {
  const started = await fixtures(page, base);
  for (const path of ["/app", "/app/repos", "/app/findings", "/app/fixes", "/tls", "/settings/members", "/scan/flow-a"]) {
    await page.goto(path);
    await expect(page.getByRole("banner").getByRole("button", { name: "New scan" })).toBeVisible();
  }
  await page.goto("/app/findings");
  await page.getByRole("banner").getByRole("button", { name: "New scan" }).click();
  const dialog = page.getByRole("dialog", { name: "New scan" });
  await dialog.getByLabel("Repository address").fill("not a repository");
  await dialog.getByRole("button", { name: "Start scan" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  expect(started).toEqual([]);
  await expect(page).toHaveURL(/\/app\/findings$/);
  await dialog.getByLabel("Repository address").fill("github.com/octocat/Hello-World");
  await dialog.getByRole("button", { name: "Start scan" }).click();
  await expect(page).toHaveURL(/\/scan\/flow-b$/);
  expect(started).toEqual([{ repo_url: REPO }]);
});

for (const [status, label] of [["done", "Scan again"], ["error", "Try again"]] as const) {
  test(`a scan that is ${status} can be repeated with the same settings`, async ({ page }) => {
    const started = await fixtures(page, { ...base, status, error_message: status === "error" ? "timed out" : null });
    await page.goto("/scan/flow-a");
    await page.getByRole("button", { name: label }).click();
    await expect(page).toHaveURL(/\/scan\/flow-b$/);
    expect(started).toEqual([{ repo_url: REPO, compliance_profile: "CNSA_2_0", data_shelf_life_years: 17 }]);
  });
}

test("a private repository's failed scan says what is missing", async ({ page }) => {
  const missing = "The QuantumPatch GitHub App isn't installed on octocat/Hello-World.";
  await fixtures(page, {
    ...base,
    status: "error",
    error_message: `CloneError: git clone failed: fatal: could not read Username. If the repository is private: ${missing}`,
  });
  await page.goto("/scan/flow-a");
  await expect(page.getByText(`That repository doesn’t exist, or it is private. ${missing}`)).toBeVisible();
});

test("another standard is only a preview until it is applied", async ({ page }) => {
  await fixtures(page, base);
  const saved: unknown[] = [];
  await page.route("**/api/scans/flow-a/profile", (route) => {
    saved.push(route.request().postDataJSON());
    return route.fulfill({ json: { ...base, compliance_profile: "EU_PQC" } });
  });
  await page.goto("/scan/flow-a");
  await page.getByRole("button", { name: /EU PQC/ }).click();
  await page.getByRole("slider").press("ArrowRight");
  await expect(page.getByText("Preview only.")).toBeVisible();
  expect(saved).toEqual([]);
  await page.getByRole("button", { name: "Reset" }).click();
  await expect(page.getByText("Preview only.")).toHaveCount(0);
  await page.getByRole("button", { name: /EU PQC/ }).click();
  await page.getByRole("button", { name: "Apply to report" }).click();
  await expect(page.getByText("Preview only.")).toHaveCount(0);
  expect(saved).toEqual([{ compliance_profile: "EU_PQC", data_shelf_life_years: 17 }]);
  // Built-in rules dismissed these, so the report must not credit AI.
  await expect(page.getByRole("tab", { name: /False alarms/ })).toBeVisible();
  await expect(page.getByText(/dismissed by AI/i)).toHaveCount(0);
});

test("the whole menu fits on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/app");
  const links = page.getByRole("navigation", { name: "Workspace" }).getByRole("link");
  await expect(links).toHaveCount(6);
  for (const link of await links.all()) await expect(link).toBeInViewport({ ratio: 1 });
  await expect(page.getByRole("banner").getByRole("button", { name: "New scan" })).toBeInViewport({ ratio: 1 });
});
