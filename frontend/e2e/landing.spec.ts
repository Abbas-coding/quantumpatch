import { expect, test } from "@playwright/test";
import { ADMIN, signIn, SIGNED_OUT } from "./helpers";

test.use({ storageState: SIGNED_OUT });

test("a mistyped repository gets a clear message and keeps the focus", async ({ page }) => {
  await page.goto("/");
  const field = page.locator("#repo-url");
  await field.fill("not a repository");
  await page.locator("#launch").getByRole("button", { name: "Scan repository", exact: true }).click();
  await expect(page.locator("#launch").getByRole("alert")).toHaveText(/Use github\.com\/owner\/repo/);
  await expect(field).toBeFocused();
  await expect(page).toHaveURL("/");
});

test("signing in keeps the repository the visitor typed", async ({ page }) => {
  await page.goto("/");
  await page.locator("#repo-url").fill("github.com/octocat/Hello-World");
  await page.locator("#launch").getByRole("button", { name: "Scan repository", exact: true }).click();
  await expect(page).toHaveURL(/\/login\?next=/);
  await signIn(page, ADMIN.email, ADMIN.password);
  await expect(page).toHaveURL("/app");
  await page.getByRole("button", { name: "New scan" }).click();
  await expect(page.getByLabel("Repository address")).toHaveValue("https://github.com/octocat/Hello-World");
});

test("the sample findings work with the keyboard", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("tab", { name: /Login tokens/ }).focus();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByRole("heading", { name: "Password reset links built on MD5" })).toBeVisible();
});

test("the landing page fits a phone", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto("/");
  const extra = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(extra).toBeLessThanOrEqual(0);
  const field = await page.locator("#repo-url").boundingBox();
  expect(field!.height).toBeGreaterThanOrEqual(44);
});

test("the first screen says what the product does", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(/Make your code\s*quantum-safe\./);
  await expect(page.getByRole("heading", { name: "Scan your GitHub repository" })).toBeInViewport();
  await expect(page.locator("#repo-url")).toBeInViewport();
});
