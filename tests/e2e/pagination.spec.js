import { test, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { mockApi } from "./helpers/mock-api.js";

test("findings table paginates large result sets and exports the complete filtered result", async ({ page }) => {
  await mockApi(page, true, null, null, { targets: [], summary: {} }, null, 51, 0);
  await page.goto("/findings.html?application=smoke-app");
  await expect(page.locator("tbody tr")).toHaveCount(25);
  await expect(page.getByRole("status").filter({ hasText: "Showing 1-25 of 51" })).toBeVisible();
  await page.getByRole("button", { name: "Next page" }).click();
  await expect(page).toHaveURL(/page=2/);
  await expect(page.locator("tbody tr")).toHaveCount(25);
  await expect(page.getByText("Smoke test finding 26")).toBeVisible();
  await page.getByLabel("Category").selectOption("maintainability");
  await expect(page).not.toHaveURL(/page=2/);
  await expect(page.locator("tbody tr")).toHaveCount(25);
  await expect(page.getByRole("status").filter({ hasText: "Showing 1-25 of 25" })).toBeVisible();
  await page.getByLabel("Category").selectOption("");
  await expect(page.locator("tbody tr")).toHaveCount(25);
  await page.getByLabel("Rows per page").selectOption("50");
  await expect(page).toHaveURL(/page_size=50/);
  await expect(page.locator("tbody tr")).toHaveCount(50);
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export as CSV" }).click();
  const download = await downloadPromise;
  const csv = await readFile(await download.path(), "utf8");
  expect(csv).toContain('"SMOKE-001","Smoke test finding 51"');
  expect(csv.trim().split("\n")).toHaveLength(52);
});

test("Manage systems paginates large application inventories and resets after filtering", async ({ page }) => {
  await mockApi(page, false, null, null, { targets: [], summary: {} }, null, 1, 51);
  await page.goto("/manage-systems.html");
  await expect(page.locator("#applicationRows tr")).toHaveCount(25);
  await expect(page.getByRole("status").filter({ hasText: "Showing 1-25 of 51" })).toBeVisible();
  await page.getByRole("button", { name: "Next page" }).click();
  await expect(page.locator("#applicationRows tr")).toHaveCount(25);
  await expect(page.getByText("System 26")).toBeVisible();
  await page.getByLabel("Search applications").fill("System 30");
  await expect(page.locator("#applicationRows tr")).toHaveCount(1);
  await expect(page.getByText("System 30")).toBeVisible();
});


for (const width of [360, 390, 768, 1024, 1440]) {
  test(`large findings table remains within the viewport at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await mockApi(page, true, null, null, { targets: [], summary: {} }, null, 51, 0);
    await page.goto("/findings.html?application=smoke-app");
    await expect(page.locator("tbody tr")).toHaveCount(25);
    const dimensions = await page.evaluate(() => ({
      viewport: window.innerWidth,
      document: document.documentElement.scrollWidth,
      body: document.body.scrollWidth,
    }));
    expect(dimensions.document, JSON.stringify(dimensions)).toBeLessThanOrEqual(width + 1);
    expect(dimensions.body, JSON.stringify(dimensions)).toBeLessThanOrEqual(width + 1);
  });
}

test("pagination controls support keyboard navigation and expose accessible names", async ({ page }) => {
  await mockApi(page, true, null, null, { targets: [], summary: {} }, null, 51, 0);
  await page.goto("/findings.html?application=smoke-app");
  const next = page.getByRole("button", { name: "Next page" });
  await next.focus();
  await expect(next).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/page=2/);
  await expect(page.getByText("Smoke test finding 26")).toBeVisible();
});
