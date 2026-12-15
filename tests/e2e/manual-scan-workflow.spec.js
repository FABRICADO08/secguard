import { test, expect } from "@playwright/test";

test("manual Run scan reports the secguard.yml preflight and legacy workflow update", async ({ page }) => {
  await page.addInitScript(() => {
    const nativeSetTimeout = window.setTimeout.bind(window);
    window.setTimeout = (callback, delay, ...args) =>
      nativeSetTimeout(callback, Math.min(Number(delay) || 0, 20), ...args);
  });

  await page.route("**/api/**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    let status = 200;
    let payload = { success: true, teams: [], repositories: [], records: [], applications: [], catalogue: {}, can_edit: false };

    if (path === "/api/auth/me") {
      payload = { github_enabled: true, authenticated: true, user: { login: "owner", name: "Owner" } };
    } else if (path === "/api/repositories" && request.method() === "GET") {
      payload = {
        success: true,
        github_enabled: true,
        repositories: [{
          name: "owner/api",
          display_name: "Customer API",
          can_trigger: true,
          private: true,
          description: "Test repository",
          teams: [],
          latest_scan: null,
        }],
      };
    } else if (path === "/api/objectives") {
      payload = {
        objectives: { max_critical: null, max_high: null, min_maintainability: null, min_health: null },
        catalogue: {},
        can_edit: false,
      };
    } else if (path === "/api/teams") {
      payload = { teams: [] };
    } else if (path === "/api/objective-records") {
      payload = { records: [], applications: [], catalogue: {}, can_edit: false };
    } else if (path === "/api/repositories/owner/api/scan" && request.method() === "POST") {
      status = 202;
      payload = {
        success: true,
        actions_url: "https://github.com/owner/api/actions/workflows/secguard.yml",
        workflow_path: ".github/workflows/secguard.yml",
        workflow_created: false,
        workflow_updated: true,
        workflow_status: {
          daily_schedule: true,
          manual_dispatch: true,
          oidc_upload: true,
          default_branch_checkout: true,
          secguard_action_sha: "cbb72843b72ac2259704e7991353bfbda96eb695",
        },
      };
    } else if (path === "/api/repositories/owner/api/scan-status") {
      payload = {
        success: true,
        run: {
          status: "in_progress",
          conclusion: null,
          created_at: new Date().toISOString(),
          completed_steps: 0,
          total_steps: 1,
          progress_percent: 0,
          html_url: "https://github.com/owner/api/actions/runs/123",
        },
      };
    }

    return route.fulfill({
      status,
      contentType: "application/json",
      body: JSON.stringify(payload),
    });
  });

  await page.goto("/manage-systems.html");
  const runScan = page.getByRole("button", { name: "Run scan" });
  await expect(runScan).toBeVisible();
  await runScan.click();

  const notice = page.locator("#scanNotice");
  await expect(notice).toContainText("Updated legacy .github/workflows/secguard.yml to the current SecGuard action before dispatch.");
  await expect(notice).toContainText("Preflight verified: daily schedule, manual dispatch, OIDC report upload, default-branch checkout.");
  await expect(notice).toContainText("Validated action pin: cbb72843b72ac2259704e7991353bfbda96eb695");
});
