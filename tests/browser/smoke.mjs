import assert from "node:assert/strict";
import { chromium } from "playwright";

const baseURL = process.env.SECGUARD_SMOKE_BASE_URL || "http://127.0.0.1:8000";
const pages = [
  "/index.html",
  "/dashboard.html",
  "/applications.html",
  "/application.html",
  "/application-health.html",
  "/attack-surface.html",
  "/findings.html",
  "/finding-detail.html",
  "/portfolio-security.html",
  "/portfolio-open-source.html",
  "/system-security.html",
  "/settings.html",
];
const failures = [];
const browser = await chromium.launch({ headless: true });

try {
  for (const width of [360, 1280]) {
    for (const path of pages) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      const errors = [];
      page.on("pageerror", error => errors.push(`uncaught: ${error.message}`));
      page.on("console", message => {
        if (message.type() === "error") errors.push(`console: ${message.text()}`);
      });
      try {
        const response = await page.goto(`${baseURL}${path}`, { waitUntil: "domcontentloaded" });
        assert.ok(response && response.status() === 200, `HTTP response was ${response?.status()}`);
        await page.waitForTimeout(350);
        const dimensions = await page.evaluate(() => ({
          viewport: document.documentElement.clientWidth,
          document: document.documentElement.scrollWidth,
          title: document.title,
        }));
        assert.ok(dimensions.title, "page title is missing");
        assert.ok(
          dimensions.document <= dimensions.viewport + 1,
          `horizontal overflow: document ${dimensions.document}px, viewport ${dimensions.viewport}px`,
        );
        assert.deepEqual(errors, [], errors.join("\n"));
      } catch (error) {
        failures.push(`${width}px ${path}: ${error.message}`);
      } finally {
        await page.close();
      }
    }
  }

  // The mobile navigation drawer must open and close with its accessible controls.
  {
    const page = await browser.newPage({ viewport: { width: 360, height: 800 } });
    await page.goto(`${baseURL}/dashboard.html`, { waitUntil: "domcontentloaded" });
    await page.getByRole("button", { name: "Open navigation" }).click();
    assert.equal(await page.locator("body").evaluate(el => el.classList.contains("nav-open")), true);
    assert.equal(await page.getByRole("button", { name: "Open navigation" }).getAttribute("aria-expanded"), "true");
    await page.getByRole("button", { name: "Close navigation" }).click();
    assert.equal(await page.locator("body").evaluate(el => el.classList.contains("nav-open")), false);
    await page.close();
  }

  // Blocked browser storage must not crash the shell or the dashboard.
  {
    const context = await browser.newContext({ viewport: { width: 360, height: 800 } });
    await context.addInitScript(() => {
      Object.defineProperty(window, "localStorage", {
        configurable: true,
        get() { throw new DOMException("Storage disabled", "SecurityError"); },
      });
    });
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto(`${baseURL}/dashboard.html`, { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(350);
    assert.ok(await page.locator("#navDrawer").count(), "navigation shell did not render");
    assert.deepEqual(errors, []);
    await context.close();
  }

  // Exercise the CSV download with a deterministic API response.
  {
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    await page.addInitScript(() => {
      window.__secguardDownload = null;
      window.__secguardBlob = null;
      URL.createObjectURL = blob => {
        window.__secguardBlob = blob;
        return "blob:secguard-smoke-test";
      };
      URL.revokeObjectURL = () => {};
      HTMLAnchorElement.prototype.click = function () {
        window.__secguardDownload = { filename: this.download, href: this.href };
      };
    });
    await page.route("**/api/portfolio/open-source", route => route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        success: true,
        totals: { systems: 1, libraries: 1, usages: 1, vulnerable: 0, major_behind: 0, license_risk: 0 },
        systems: [{
          id: "smoke-system", name: "Smoke system", scan_date: "2026-12-07",
          rating: 90, dependencies: 1, direct: 1, vulnerable: 0,
          major_behind: 0, license_risk: 0, libyears: 0, severity: "low",
        }],
        libraries: [{
          name: "smoke-library", ecosystem: "npm", advisories: [], usages: [{
            system_id: "smoke-system", system: "Smoke system", version: "1.0.0",
            direct: true, behind: { major: 0 },
          }],
          latest: "1.0.0", license: "MIT", license_category: "permissive",
          license_risk: false, major_behind: 0, severity: "low",
        }],
      }),
    }));
    await page.goto(`${baseURL}/portfolio-open-source.html`, { waitUntil: "domcontentloaded" });
    await page.getByRole("button", { name: "Export as CSV" }).click();
    const download = await page.evaluate(async () => ({
      ...window.__secguardDownload,
      csv: window.__secguardBlob ? await window.__secguardBlob.text() : "",
    }));
    assert.equal(download.filename, "secguard-open-source.csv");
    assert.match(download.csv, /Library,Ecosystem,System,Version/);
    assert.match(download.csv, /smoke-library,npm,Smoke system,1.0.0/);
    await page.close();
  }
} catch (error) {
  failures.push(`interaction smoke test: ${error.message}`);
} finally {
  await browser.close();
}

if (failures.length) {
  for (const failure of failures) console.error(`FAIL ${failure}`);
  process.exitCode = 1;
} else {
  console.log(`Passed: ${pages.length} pages at 360px and 1280px, mobile drawer, blocked storage and CSV export.`);
}
