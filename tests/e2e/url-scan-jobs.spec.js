import { test, expect } from "@playwright/test";

test("public URL scan is queued durably and can be cancelled from the progress panel", async ({ page }) => {
  const job = {
    id: "job-url-123",
    kind: "url_discovery",
    status: "queued",
    attempts: 0,
    max_attempts: 3,
    progress: {},
    result: null,
    error_code: null,
  };

  await page.route("**/api/**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    let status = 200;
    let payload = { success: true, repositories: [], teams: [], applications: [], records: [], catalogue: {}, can_edit: false };

    if (url.pathname === "/api/auth/me") {
      payload = { github_enabled: true, authenticated: true, user: { login: "owner" } };
    } else if (url.pathname === "/api/repositories" && request.method() === "GET") {
      payload = { success: true, github_enabled: true, repositories: [] };
    } else if (url.pathname === "/api/jobs/url-scan" && request.method() === "POST") {
      expect(request.headers()["idempotency-key"]).toBeTruthy();
      expect(request.postDataJSON()).toEqual({ url: "https://example.com" });
      status = 202;
      payload = { success: true, job };
    } else if (url.pathname === "/api/jobs/job-url-123/cancel" && request.method() === "POST") {
      payload = { success: true, job: { ...job, status: "cancelled" } };
    } else if (url.pathname === "/api/jobs/job-url-123") {
      payload = { success: true, job };
    }

    return route.fulfill({ status, contentType: "application/json", body: JSON.stringify(payload) });
  });

  await page.goto("/index.html");
  await page.getByLabel("Application URL").fill("https://example.com");
  await page.getByRole("button", { name: "Queue URL scan" }).click();

  await expect(page.locator("#webScanStatus")).toContainText("persisted");
  await expect(page.getByRole("button", { name: "Cancel scan" })).toBeVisible();
  await page.getByRole("button", { name: "Cancel scan" }).click();
  await expect(page.locator("#webScanProgress")).toContainText("Scan cancelled.");
});
