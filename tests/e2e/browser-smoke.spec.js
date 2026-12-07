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
  await page.route("**/api/**", async route => {
    const url = new URL(route.request().url());
    if (url.pathname === "/api/auth/me") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          github_enabled: false,
          authenticated: false,
          user: null,
        }),
      });
    }
    if (withFinding && url.pathname === "/api/applications/smoke-app/findings") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ findings: [finding] }),
      });
    }
    if (withFinding && url.pathname === "/api/applications/smoke-app/findings/smoke-finding") {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ finding, can_edit: false }),
      });
    }
    return route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({ error: "Synthetic API unavailable in browser smoke test." }),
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
