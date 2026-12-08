import { test, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";

const pages = [
  ["/index.html", ""],
  ["/dashboard.html", ""],
  ["/applications.html", ""],
  ["/application.html?application=smoke-app", "smoke-app"],
  ["/application-health.html?application=smoke-app", "smoke-app"],
  ["/system-security.html?application=smoke-app", "smoke-app"],
  ["/portfolio-security.html", ""],
  ["/portfolio-open-source.html", ""],
  ["/attack-surface.html?application=smoke-app", "smoke-app"],
  ["/findings.html?application=smoke-app", "smoke-app"],
  ["/finding-detail.html?application=smoke-app&finding=smoke-finding", "smoke-app"],
  ["/settings.html", ""],
];

const finding = {
  id: "smoke-finding",
  title: "Smoke test finding",
  rule_id: "SMOKE-001",
  severity: "high",
  risk: { score: 75 },
  workflow: { status: "open" },
  detected_at: "2026-12-01T12:00:00Z",
  confidence: "high",
  platform: "Repository",
  category: "security",
  owasp: "A03:2021 Injection",
  cwe: "CWE-89",
  location: "src/example.py:12",
  description: "Synthetic browser smoke-test fixture.",
  recommendation: "Use parameterized queries.",
  evidence: { fixture: true },
};

async function mockApi(page, withFinding = false) {
  const application = {
    id: "smoke-app",
    name: "Smoke Test Application",
    platform: "Repository",
    status_code: 200,
    response_time_ms: 12,
    security: {
      total_findings: 1, rules_evaluated: 10, risk_score: 25, risk_grade: "A",
      recommendations: [{
        rule_id: "SMOKE-001",
        action: "Use parameterized queries for all user-controlled SQL values.",
        recommendation: "Use parameterized queries for all user-controlled SQL values.",
        rationale: "Untrusted input is currently concatenated into SQL text.",
        priority: "P1",
        priority_score: 90,
        impact: { level: "high" },
        effort: { level: "low" },
        affected_scope: { count: 1, finding_count: 1, locations: ["src/example.py:12"], locations_omitted: 0 },
        verification: { steps: ["Run SQL injection tests and verify payloads are treated as data."] },
        guidance_basis: "rule-based-evidence",
        finding_count: 1,
      }],
    },
    attack_surface: { pages: [], forms: [], scripts: [], endpoints: [], exposed_paths: [], libraries: [] },
    repository: {
      repository: { name: "owner/repo", url: "https://github.com/owner/repo" },
      health: {},
      statistics: {},
      freshness: {},
      licenses: {},
      quality: {},
      dependencies: [],
    },
    history: [],
  };
  const responses = [
    ["/api/auth/me", { github_enabled: false, authenticated: false, user: null }],
    ["/api/portfolio/summary", { systems: [] }],
    ["/api/portfolio/security", { systems: [] }],
    ["/api/portfolio/open-source", { systems: [] }],
    ["/api/repositories", { github_enabled: false, repositories: [] }],
    ["/api/objectives", {
      objectives: { max_critical: null, max_high: null, min_maintainability: null, min_health: null },
      catalogue: {}, can_edit: false,
    }],
    ["/api/teams", { teams: [] }],
    ["/api/tickets", { provider: null, configured: false, missing: [], can_edit: false }],
    ["/api/alerts", { channels: { slack: false, teams: false, email: false }, min_severity: "high", can_edit: false }],
    ["/api/health", { status: "ok", service: "SecGuard test fixture", version: "test" }],
    ["/api/applications/smoke-app", { application, model_statistics: {} }],
    ["/api/applications/smoke-app/findings", { findings: [finding] }],
    ["/api/applications/smoke-app/findings/smoke-finding", {
      finding,
      remediation: {
        action: "Use parameterized queries for all user-controlled SQL values.",
        recommendation: "Use parameterized queries for all user-controlled SQL values.",
        rationale: "Untrusted input is currently concatenated into SQL text.",
        guidance_status: "available",
        guidance_basis: "rule-based-evidence",
        priority: "P1",
        priority_score: 90,
        impact: { level: "high" },
        effort: { level: "low" },
        affected_scope: { count: 1 },
        verification: { steps: ["Run SQL injection tests and verify payloads are treated as data."] },
        limitations: [],
      },
      can_edit: false,
    }],
  ];
  const byPath = new Map(responses);
  await page.route("**/api/**", async route => {
    const url = new URL(route.request().url());
    const payload = withFinding || url.pathname !== "/api/applications/smoke-app/findings"
      ? byPath.get(url.pathname)
      : { findings: [] };
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(payload || { success: true, items: [], systems: [], repositories: [], teams: [], findings: [] }),
    });
  });
}

for (const [path] of pages) {
  for (const width of [360, 1280]) {
    test(`${path.split("?")[0]} renders at ${width}px without browser errors or horizontal overflow`, async ({ browser }) => {
      const context = await browser.newContext({
        viewport: { width, height: 900 },
      });
      const page = await context.newPage();
      const browserErrors = [];
      page.on("pageerror", error => browserErrors.push(error.message));
      page.on("console", message => {
        if (message.type() === "error") browserErrors.push(message.text());
      });
      await mockApi(page);
      const response = await page.goto(path, { waitUntil: "networkidle" });
      expect(response?.status()).toBe(200);
      await expect(page.locator("body")).not.toBeEmpty();
      await expect(page.locator(".app")).toBeVisible();
      const dimensions = await page.evaluate(() => ({
        viewport: window.innerWidth,
        document: document.documentElement.scrollWidth,
        body: document.body.scrollWidth,
      }));
      expect(dimensions.document, JSON.stringify(dimensions)).toBeLessThanOrEqual(width + 1);
      expect(dimensions.body, JSON.stringify(dimensions)).toBeLessThanOrEqual(width + 1);
      expect(browserErrors, browserErrors.join("\n")).toEqual([]);
      await context.close();
    });
  }
}

test("application recommendations surface priority, action and verification", async ({ page }) => {
  await mockApi(page, true);
  await page.goto("/application.html?application=smoke-app");
  await expect(page.getByText("P1")).toBeVisible();
  await expect(page.getByText("Use parameterized queries for all user-controlled SQL values.")).toBeVisible();
  await expect(page.getByText(/Run SQL injection tests/)).toBeVisible();
});

test("finding detail surfaces structured remediation and verification", async ({ page }) => {
  await mockApi(page, true);
  await page.goto("/finding-detail.html?application=smoke-app&finding=smoke-finding");
  await expect(page.getByRole("heading", { name: "Remediation guidance" })).toBeVisible();
  await expect(page.getByText("Use parameterized queries for all user-controlled SQL values.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "How to verify" })).toBeVisible();
});

test("mobile navigation drawer opens and closes with Escape", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await mockApi(page);
  await page.goto("/dashboard.html");
  const toggle = page.getByRole("button", { name: "Open navigation" });
  await expect(toggle).toBeVisible();
  await toggle.click();
  await expect(page.locator("body")).toHaveClass(/nav-open/);
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("Escape");
  await expect(page.locator("body")).not.toHaveClass(/nav-open/);
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
});

test("pages remain usable when browser storage throws", async ({ page }) => {
  await page.addInitScript(() => {
    for (const method of ["getItem", "setItem", "removeItem"]) {
      Object.defineProperty(Storage.prototype, method, {
        configurable: true,
        value() { throw new DOMException("Storage disabled", "SecurityError"); },
      });
    }
  });
  await mockApi(page);
  await page.goto("/applications.html");
  await expect(page.getByRole("heading", { name: "My Applications" })).toBeVisible();
  await expect(page.locator(".app")).toBeVisible();
});

test("findings CSV export downloads the expected columns and finding", async ({ page }) => {
  await mockApi(page, true);
  await page.goto("/findings.html?application=smoke-app");
  await expect(page.getByText("Smoke test finding")).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export as CSV" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("secguard-findings.csv");
  const filePath = await download.path();
  const csv = await readFile(filePath, "utf8");
  expect(csv).toContain('"Rule","Title","Severity"');
  expect(csv).toContain('"SMOKE-001","Smoke test finding","high"');
});
