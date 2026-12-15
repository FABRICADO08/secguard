import { test, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";

const pages = [
  ["/index.html", ""],
  ["/dashboard.html", ""],
  ["/manage-systems.html", ""],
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

async function mockApi(page, withFinding = false, portfolioSummary = null, openSourceOverview = null, hybridTargetData = { targets: [], summary: {} }, lowCodeHealth = null) {
  const application = {
    id: "smoke-app",
    name: "Smoke Test Application",
    platform: "Repository",
    status_code: 200,
    response_time_ms: 12,
    security: { total_findings: 1, rules_evaluated: 10, risk_score: 25, risk_grade: "A" },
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
  if (lowCodeHealth) application.health = { low_code: lowCodeHealth };
  const objectiveRecords = {
    records: [{
      id: "smoke-objective",
      name: "Zero critical findings",
      description: "Keep critical findings at zero.",
      metric: "max_critical",
      target: 0,
      scope: "system",
      application_id: "smoke-app",
      system_name: "Smoke Test Application",
      owner: "Security Team",
      due_date: "2026-12-31",
      status: "active",
      history: [{ action: "created", actor: "github:smoke", at: "2026-12-01T12:00:00Z" }],
      progress: {
        status: "met",
        actual: 0,
        freshness: "fresh",
        scan_id: "smoke-scan",
        scan_updated_at: "2026-12-10T12:00:00Z",
        reason: "",
        history: [{ scan_id: "smoke-scan", scan_updated_at: "2026-12-10T12:00:00Z", status: "met", actual: 0, met: true }],
      },
    }],
    applications: [{ id: "smoke-app", name: "Smoke Test Application", platform: "Repository" }],
    catalogue: {
      max_critical: { label: "Critical findings at most", kind: "count", min: 0, max: 10000 },
      max_high: { label: "High findings at most", kind: "count", min: 0, max: 10000 },
      min_maintainability: { label: "Maintainability at least (stars)", kind: "stars", min: 0.5, max: 5.5 },
      min_health: { label: "Health score at least", kind: "score", min: 0, max: 100 },
    },
    measurement_window_days: 30,
    can_edit: true,
  };
  const responses = [
    ["/api/auth/me", { github_enabled: false, authenticated: false, user: null }],
    ["/api/portfolio/summary", portfolioSummary || { systems: [] }],
    ["/api/portfolio/security", { systems: [] }],
    ["/api/portfolio/open-source", openSourceOverview || { systems: [] }],
    ["/api/repositories", { github_enabled: false, repositories: [] }],
    ["/api/objectives", {
      objectives: { max_critical: null, max_high: null, min_maintainability: null, min_health: null },
      catalogue: {}, can_edit: false,
    }],
    ["/api/teams", { teams: [] }],
    ["/api/objective-records", objectiveRecords],
    ["/api/tickets", { provider: null, configured: false, missing: [], can_edit: false }],
    ["/api/alerts", { channels: { slack: false, teams: false, email: false }, min_severity: "high", can_edit: false }],
    ["/api/health", { status: "ok", service: "SecGuard test fixture", version: "test" }],
    ["/api/applications/smoke-app", { application, model_statistics: {} }],
    ["/api/applications/smoke-app/findings", { findings: [finding] }],
    ["/api/applications/smoke-app/findings/smoke-finding", { finding, can_edit: false }],
  ];
  const byPath = new Map(responses);
  let targetState = structuredClone(hybridTargetData);
  await page.route("**/api/**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    let payload;

    if (url.pathname === "/api/applications/smoke-app/targets" && method === "GET") {
      payload = targetState;
    } else if (url.pathname === "/api/applications/smoke-app/targets" && method === "POST") {
      payload = { success: true, target: request.postDataJSON() };
    } else if (url.pathname === "/api/applications/smoke-app/targets/scan" && method === "POST") {
      payload = { success: true, results: [], summary: targetState.summary };
    } else {
      const targetPrefix = "/api/applications/smoke-app/targets/";
      const targetParts = url.pathname.startsWith(targetPrefix)
        ? url.pathname.slice(targetPrefix.length).split("/")
        : [];
      const targetId = targetParts.length === 1 ? decodeURIComponent(targetParts[0]) : "";
      const isTargetScan = targetParts.length === 2 && targetParts[1] === "scan";
      if (targetId && method === "PATCH") {
        const changes = request.postDataJSON();
        targetState.targets = targetState.targets.map(target =>
          target.id === targetId ? { ...target, ...changes } : target
        );
        payload = { success: true, target: targetState.targets.find(target => target.id === targetId) };
      } else if (targetId && method === "DELETE") {
        targetState.targets = targetState.targets.filter(target => target.id !== targetId);
        payload = { success: true };
      } else if (isTargetScan && method === "POST") {
        payload = { success: true, result: { status: "completed" } };
      }

    }

    if (payload === undefined) {
      payload = withFinding || url.pathname !== "/api/applications/smoke-app/findings"
        ? byPath.get(url.pathname)
        : { findings: [] };
    }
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
      await page.keyboard.press("Tab");
      await expect(page.locator(".skip-link")).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(page.locator("#view")).toBeFocused();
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
  await page.goto("/manage-systems.html");
  await expect(page.getByRole("heading", { name: "Manage systems" })).toBeVisible();
  await expect(page.locator(".app")).toBeVisible();
});

test("governed objectives show source evidence in portfolio and system views", async ({ page }) => {
  await mockApi(page);
  await page.goto("/manage-systems.html");
  await expect(page.getByRole("heading", { name: "Governed objectives" })).toBeVisible();
  await expect(page.getByText("Zero critical findings")).toBeVisible();
  await expect(page.getByText(/Source scan smoke-scan/)).toBeVisible();
  await expect(page.getByText("Scan history (1)")).toBeVisible();

  await page.goto("/application.html?application=smoke-app");
  await expect(page.getByRole("heading", { name: "Governed objectives" })).toBeVisible();
  await expect(page.getByText(/Source scan smoke-scan/)).toBeVisible();
  await expect(page.getByText("Scan history (1)")).toBeVisible();
});

test("objective creation submits a system scope, owner and due date", async ({ page }) => {
  await mockApi(page);
  await page.goto("/manage-systems.html");
  await page.locator("#objectiveRecordName").fill("Maintain healthy application");
  await page.locator("#objectiveRecordScope").selectOption("system");
  await page.locator("#objectiveRecordSystem").selectOption("smoke-app");
  await page.locator("#objectiveRecordOwner").fill("Platform Security");
  await page.locator("#objectiveRecordDue").fill("2027-01-31");
  const request = page.waitForRequest(request =>
    request.url().includes("/api/objective-records") && request.method() === "POST"
  );
  await page.getByRole("button", { name: "Create objective" }).click();
  const submitted = await request;
  const payload = submitted.postDataJSON();
  expect(payload.scope).toBe("system");
  expect(payload.application_id).toBe("smoke-app");
  expect(payload.owner).toBe("Platform Security");
  expect(payload.due_date).toBe("2027-01-31");
});


test("objective editing and retirement submit audited lifecycle actions", async ({ page }) => {
  await mockApi(page);
  page.on("dialog", dialog => dialog.accept());
  await page.goto("/manage-systems.html");

  const edit = page.locator('[data-objective-update="smoke-objective"]');
  await page.locator("details.objective-record-edit > summary").first().click();
  await edit.locator('[name="name"]').fill("Maintain healthy application");
  await edit.locator('[name="owner"]').fill("Platform Security");
  await edit.locator('[name="due_date"]').fill("2027-02-28");
  const updateRequest = page.waitForRequest(request =>
    request.url().endsWith("/api/objective-records/smoke-objective") &&
    request.method() === "PATCH"
  );
  await edit.getByRole("button", { name: "Save changes" }).click();
  const updated = await updateRequest;
  const updatePayload = updated.postDataJSON();
  expect(updatePayload.name).toBe("Maintain healthy application");
  expect(updatePayload.owner).toBe("Platform Security");
  expect(updatePayload.due_date).toBe("2027-02-28");

  const retireRequest = page.waitForRequest(request =>
    request.url().endsWith("/api/objective-records/smoke-objective/retire") &&
    request.method() === "POST"
  );
  await page.locator('[data-objective-retire="smoke-objective"]').click();
  await retireRequest;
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



test("portfolio security compares per-system history and excludes partial scans", async ({ page }) => {
  const system = {
    id: "smoke-app",
    name: "Smoke Test Application",
    url: "https://github.com/owner/repo",
    platform: "Repository",
    status: "analyzed",
    scan_date: "2026-12-10T12:00:00Z",
    scan_count: 3,
    history_start: "2026-11-15T12:00:00Z",
    risk_score: 35,
    risk_score_delta: 5,
    component_exposure: { available: true, components: 12, vulnerabilities: 3, affected_components: 2 },
    component_delta: { components: 2, vulnerabilities: 1, affected_components: 1 },
    rating: 3.4,
    total_findings: 1,
    severity_counts: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
    severity_deltas: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
    activity: { new: 0, existing: 0, regressed: 1, resolved: 0 },
    comparison_comparable: true,
    coverage_note: "",
    history: [
      {
        id: "scan-old",
        scan_date: "2026-11-15T12:00:00Z",
        status: "analyzed",
        risk_score: 30,
        total_findings: 1,
        severity_deltas: {},
        activity: { new: 1, existing: 0, regressed: 0, resolved: 0 },
        comparable: false,
        risk_score_delta: null,
        component_exposure: { available: true, components: 10, vulnerabilities: 2, affected_components: 1 },
        component_delta: null,
      },
      {
        id: "scan-partial",
        scan_date: "2026-12-05T12:00:00Z",
        status: "partial",
        risk_score: 5,
        total_findings: 0,
        severity_deltas: {},
        activity: { new: 0, existing: 0, regressed: 0, resolved: 0 },
        comparable: false,
        risk_score_delta: null,
        component_exposure: { available: true, components: 2, vulnerabilities: 0, affected_components: 0 },
        component_delta: null,
      },
      {
        id: "scan-new",
        scan_date: "2026-12-10T12:00:00Z",
        status: "analyzed",
        risk_score: 35,
        total_findings: 1,
        severity_deltas: { high: 1 },
        activity: { new: 0, existing: 0, regressed: 1, resolved: 0 },
        comparable: true,
        risk_score_delta: 5,
        component_exposure: { available: true, components: 12, vulnerabilities: 3, affected_components: 2 },
        component_delta: { components: 2, vulnerabilities: 1, affected_components: 1 },
      },
    ],
  };
  const summary = {
    systems: [system],
    trend: [{
      month: "2026-12",
      new: 0,
      existing: 0,
      regressed: 1,
      resolved: 0,
      partial_scans: 1,
    }],
    totals: {
      systems: 1,
      findings: 1,
      rating: 3.4,
      severity_counts: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
      activity: { new: 0, existing: 0, regressed: 1, resolved: 0 },
      component_exposure: {
        systems_with_inventory: 1,
        systems_with_vulnerability_data: 1,
        components: 12,
        vulnerabilities: 3,
        affected_components: 2,
      },
    },
  };

  await mockApi(page, false, summary);
  await page.goto("/portfolio-security.html");
  await expect(page.getByRole("heading", { name: "System history comparison" })).toBeVisible();
  await expect(page.locator("#systemRiskHistory svg")).toHaveCount(1);
  await expect(page.locator("#systemComponentHistory svg")).toHaveCount(1);
  await expect(page.locator("#systemHistoryNote")).toContainText("Showing 2 complete scans");
  await expect(page.locator("#systemHistoryNote")).toContainText("incomplete scans are excluded");
});



test("dashboard filters update metrics, charts, ranking and matching exports", async ({ page }) => {
  const history = (id, risk, status = "analyzed", day = "2026-12-10") => ({
    id,
    scan_date: `${day}T12:00:00Z`,
    risk_score: risk,
    status,
    activity: { new: 1, existing: 1, regressed: 0, resolved: 0 },
    severity_counts: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
    severity_deltas: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
    health: {
      overall: { score: 100 - risk, grade: "B" },
      security: { score: 90 - risk, grade: "B" },
      open_source: { score: 95 - risk, grade: "A" },
    },
    maintainability: 4.2,
  });
  const system = (id, name, risk, severity, status = "analyzed") => ({
    id,
    name,
    url: `https://github.com/owner/${id}`,
    platform: "Repository",
    status,
    scan_date: "2026-12-10T12:00:00Z",
    scan_count: 3,
    risk_score: risk,
    rating: Math.round((5 - risk / 100 * 4.5) * 10) / 10,
    total_findings: severity.critical + severity.high + severity.medium + severity.low,
    severity_counts: { ...severity, info: 0 },
    severity_deltas: { critical: 0, high: 1, medium: 0, low: 0 },
    activity: { new: 1, existing: 1, regressed: 0, resolved: 0 },
    objectives: null,
    overdue: 0,
    history: [
      history(`${id}-old`, risk + 10, "analyzed", "2026-10-15"),
      history(`${id}-mid`, risk + 5, "analyzed", "2026-11-15"),
      history(`${id}-latest`, risk, status, "2026-12-10"),
    ],
  });
  const summary = {
    systems: [
      system("api", "API Service", 80, { critical: 1, high: 2, medium: 0, low: 0 }),
      system("web", "Web Portal", 10, { critical: 0, high: 0, medium: 1, low: 0 }),
      system("model", "Mendix Model", 5, { critical: 0, high: 0, medium: 0, low: 0 }, "partial"),
    ],
    teams: [],
  };

  await mockApi(page, false, summary);
  await page.goto("/dashboard.html");
  await expect(page.getByRole("heading", { name: "Health dimensions" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Severity posture and deltas" })).toBeVisible();
  await expect(page.locator("#severityTrend svg")).toHaveCount(1);
  await expect(page.locator("#severityDeltaTable table")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Finding movement" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Monthly scan and remediation activity" })).toBeVisible();
  await expect(page.locator("#systemRows tr")).toHaveCount(3);
  await expect(page.locator("#systemRows tr").first()).toContainText("API Service");

  await page.getByRole("button", { name: "Needs attention" }).click();
  await expect(page.locator("#systemRows tr")).toHaveCount(2);
  await expect(page.locator("#systemRows")).toContainText("Mendix Model");
  const partialRow = page.locator("#systemRows tr").filter({ hasText: "Mendix Model" });
  await expect(partialRow).toContainText("Partial");
  await expect(partialRow).toContainText("10 / 100");
  await expect(page.locator("#systemRows")).not.toContainText("Web Portal");

  await page.locator("#systemSearch").fill("api");
  await expect(page.locator("#systemRows tr")).toHaveCount(1);
  await expect(page.locator("#systemRows")).toContainText("API Service");
  await expect(page.locator("#exportPdf")).toHaveAttribute("href", /filter=attention.*search=api/);

  const downloadPromise = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("secguard-portfolio.csv");
  const filePath = await download.path();
  const csv = await readFile(filePath, "utf8");
  expect(csv).toContain('"System","URL","Platform","Last scan"');
  expect(csv).toContain('"Low","Informational","New","Persistent","Regressed","Resolved","Generated at"');
  expect(csv).toContain('"API Service"');
  expect(csv).not.toContain('"Web Portal"');

  await page.locator("#periodSelect").selectOption("3");
  await expect(page.locator("#exportPdf")).toHaveAttribute("href", /months=3/);
});


test("open-source inventory filters, provenance and CSV stay in the selected scope", async ({ page }) => {
  const usage = (systemId, system, version, updateStatus, major, source) => {
    const affected = systemId === "api" && version === "4.17.15";
    return {
    system_id: systemId,
    system_key: `${systemId}-stable-key`,
    scan_id: systemId,
    system,
    scan_date: "2026-12-08T00:00:00Z",
    manifest: "package.json",
    line: 12,
    dependency_path: "unknown",
    detected_version: version,
    declared_spec: "",
    version,
    direct: true,
    scope: "runtime",
    reachability: "imported",
    behind: { major, minor: 0, patch: 0 },
    update_status: updateStatus,
    advisories: affected ? ["GHSA-lodash"] : [],
    advisory_details: affected ? [{
      id: "GHSA-lodash", severity: "high", minimum_fix: "4.17.19",
      source: "OSV", source_url: "https://osv.dev/", source_modified_at: "2026-12-07T00:00:00Z",
    }] : [],
    advisory_status: "available",
    advisory_checked_at: "2026-12-08T00:00:00Z",
    advisory_latest_record_modified_at: "2026-12-07T00:00:00Z",
    license_spdx: "MIT",
    license_category: "permissive",
    license_policy: { status: "compliant" },
    license_provenance: { source, observed_at: "2026-12-07T00:00:00Z" },
    };
  };
  const openSourceOverview = {
    totals: {
      systems: 3, libraries: 3, usages: 4, vulnerable: 1, major_behind: 1,
      license_risk: 0, license_policy_violations: 0, license_policy_reviews: 0,
      license_policy_exceptions: 0, advisory_incomplete: 0, inventory_unavailable: 1,
      advisories: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
      license_categories: { permissive: 2, unknown: 1 },
    },
    systems: [
      {
        id: "api", name: "API Service", platform: "Repository", scan_date: "2026-12-08T00:00:00Z",
        rating: 4.5, libyears: 0.5, dependencies: 2, direct: 2, vulnerable: 1, severity: "high",
        major_behind: 1, license_risk: 0, license_policy_violations: 0, license_policy_reviews: 0,
        license_policy_exceptions: 0, advisory_status: "available", advisory_checked_at: "2026-12-08T00:00:00Z",
        advisory_latest_record_modified_at: "2026-12-07T00:00:00Z",
        component_inventory_status: "available", component_inventory_note: "",
      },
      {
        id: "web", name: "Web Portal", platform: "Repository", scan_date: "2026-12-08T00:00:00Z",
        rating: 4.2, libyears: 0.1, dependencies: 2, direct: 2, vulnerable: 0, severity: "",
        major_behind: 0, license_risk: 0, license_policy_violations: 0, license_policy_reviews: 0,
        license_policy_exceptions: 0, advisory_status: "available", advisory_checked_at: "2026-12-08T00:00:00Z",
        advisory_latest_record_modified_at: "2026-12-07T00:00:00Z",
        component_inventory_status: "available", component_inventory_note: "",
      },
      {
        id: "mendix", name: "Mendix Model", platform: "Mendix", scan_date: "2026-12-08T00:00:00Z",
        rating: null, libyears: null, dependencies: 0, direct: 0, vulnerable: 0, severity: "",
        major_behind: 0, license_risk: 0, license_policy_violations: 0, license_policy_reviews: 0,
        license_policy_exceptions: 0, advisory_status: "unknown", advisory_checked_at: "",
        advisory_latest_record_modified_at: "", component_inventory_status: "not_provided",
        component_inventory_note: "No package dependency inventory was supplied.",
      },
    ],
    libraries: [
      {
        name: "lodash", ecosystem: "npm", aliases: [], latest: "4.17.21", systems: 2,
        versions: ["4.17.15", "4.17.21"], severity: "high", major_behind: 1,
        update_status: "behind", license: "MIT", license_category: "permissive",
        license_risk: false, license_policy_status: "compliant", license_policy_violations: 0,
        license_policy_reviews: 0, license_policy_exceptions: 0,
        advisories: [{ id: "GHSA-lodash", severity: "high", source: "OSV", source_url: "https://osv.dev/", minimum_fix: "4.17.19", source_modified_at: "2026-12-07T00:00:00Z", aliases: [] }],
        usages: [
          usage("api", "API Service", "4.17.15", "behind", 1, "package.json"),
          usage("web", "Web Portal", "4.17.21", "current", 0, "package.json"),
        ],
      },
      {
        name: "requests", ecosystem: "PyPI", aliases: [], latest: "2.32.5", systems: 1,
        versions: ["2.32.5"], severity: "low", major_behind: 0, update_status: "current",
        license: "Apache-2.0", license_category: "permissive", license_risk: false,
        license_policy_status: "compliant", license_policy_violations: 0, license_policy_reviews: 0,
        license_policy_exceptions: 0, advisories: [],
        usages: [usage("api", "API Service", "2.32.5", "current", 0, "requirements.txt")],
      },
      {
        name: "axios", ecosystem: "npm", aliases: [], latest: "", systems: 1,
        versions: ["1.0.0"], severity: "", major_behind: 0, update_status: "unknown",
        license: "", license_category: "unknown", license_risk: false,
        license_policy_status: "unknown", license_policy_violations: 0, license_policy_reviews: 0,
        license_policy_exceptions: 0, advisories: [],
        usages: [usage("web", "Web Portal", "1.0.0", "unknown", 0, "package.json")],
      },
    ],
  };

  await mockApi(page, false, null, openSourceOverview);
  await page.goto("/portfolio-open-source.html");
  await expect(page.getByRole("heading", { name: "Open source health" })).toBeVisible();
  await expect(page.locator("#systemRows")).toContainText("Mendix Model");
  await expect(page.locator("#systemRows")).toContainText("Not provided");
  await expect(page.locator("#libraryRows tr")).toHaveCount(3);

  await page.locator("#librarySort").selectOption("systems");
  await expect(page.locator("#libraryRows tr").first()).toContainText("lodash");
  await page.locator("#librarySort").selectOption("name");
  await expect(page.locator("#libraryRows tr").first()).toContainText("axios");
  await page.locator("#librarySort").selectOption("severity");
  await page.locator("#librarySearch").fill("GHSA-lodash");
  await expect(page.locator("#libraryRows tr")).toHaveCount(1);
  await page.locator("#librarySearch").fill("");

  await page.locator("#librarySystem").selectOption("api");
  await expect(page.locator("#libraryRows tr")).toHaveCount(2);
  await expect(page.locator("#libraryRows")).not.toContainText("axios");
  await expect(page.locator("#libraryRows")).not.toContainText("Web Portal");

  await page.locator("#libraryEcosystem").selectOption("npm");
  await expect(page.locator("#libraryRows tr")).toHaveCount(1);
  await expect(page.locator("#libraryRows")).toContainText("lodash");

  await page.locator("#librarySeverity").selectOption("high");
  await page.locator("#libraryLicence").selectOption("permissive");
  await page.locator("#libraryUpdate").selectOption("behind");
  await expect(page.locator("#libraryRows tr")).toHaveCount(1);

  const downloadPromise = page.waitForEvent("download");
  await page.locator("#exportLibraries").click();
  const download = await downloadPromise;
  const filePath = await download.path();
  const csv = await readFile(filePath, "utf8");
  expect(csv).toContain('"Library","Ecosystem","System","System key","Scan ID","Scan date","Manifest"');
  expect(csv).toContain('"lodash"');
  expect(csv).toContain('"4.17.19"');
  expect(csv).toContain('"https://osv.dev/"');
  expect(csv).toContain('"API Service"');
  expect(csv).not.toContain('"Web Portal"');
  expect(csv).not.toContain('"requests"');
});


test("first scan shows workflow failure instead of waiting ten minutes for a missing report", async ({ page }) => {
  await page.addInitScript(() => {
    const nativeSetTimeout = window.setTimeout.bind(window);
    window.setTimeout = (callback, _delay, ...args) => nativeSetTimeout(callback, 0, ...args);
  });

  await page.route("**/api/**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    let payload = { success: true, items: [], systems: [], repositories: [], teams: [], findings: [] };

    if (path === "/api/auth/me") {
      payload = { github_enabled: true, authenticated: true, user: { login: "owner" } };
    } else if (path === "/api/repositories" && request.method() === "GET") {
      payload = { success: true, github_enabled: true, repositories: [], objectives: {}, health: {} };
    } else if (path === "/api/objectives") {
      payload = { objectives: {}, catalogue: {}, can_edit: false };
    } else if (path === "/api/teams") {
      payload = { teams: [] };
    } else if (path === "/api/objective-records") {
      payload = { records: [], applications: [], catalogue: {}, can_edit: false };
    } else if (path === "/api/tickets") {
      payload = { provider: null, configured: false, missing: [], can_edit: false };
    } else if (path === "/api/alerts") {
      payload = { channels: { slack: false, teams: false, email: false }, min_severity: "high", can_edit: false };
    } else if (path === "/api/portfolio/summary") {
      payload = { systems: [] };
    } else if (path === "/api/portfolio/security" || path === "/api/portfolio/open-source") {
      payload = { systems: [] };
    } else if (path === "/api/repositories/register" && request.method() === "POST") {
      payload = {
        success: true,
        repository: "owner/api",
        workflow_installed: true,
        daily_schedule: true,
        manual_dispatch: true,
        oidc_upload: true,
        main_checkout: true,
        first_scan_started: true,
        scan_actions_url: "https://github.com/owner/api/actions/workflows/secguard.yml",
      };
    } else if (path === "/api/repositories/owner/api/scan-status") {
      payload = {
        success: true,
        run: {
          status: "completed",
          conclusion: "failure",
          scan_outcome: "failed",
          failed_steps: ["Upload scan report"],
          created_at: new Date().toISOString(),
          completed_steps: 1,
          total_steps: 1,
          progress_percent: 100,
          html_url: "https://github.com/owner/api/actions/runs/123",
        },
      };
    }

    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(payload),
    });
  });

  await page.goto("/manage-systems.html");
  await page.locator("#repositoryUrl").fill("https://github.com/owner/api");
  await page.getByRole("button", { name: "Add application" }).click();
  await expect(page.locator("#firstScanProgress")).toContainText("First scan failed: Upload scan report");
});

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
          secguard_action_sha: "5586b3ff7ab8c69edcc3a5619974021fb3229b26",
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
  await expect(notice).toContainText("Validated action pin: 5586b3ff7ab8c69edcc3a5619974021fb3229b26");
});


test("hybrid target manager edits labels and supported schedules, runs model targets and validates scan-all", async ({ page }) => {
  const targets = [
    { id: "target-url", type: "url", label: "Public website", source: "https://app.example.test", enabled: true, schedule: "manual", status: "pending", history: [] },
    { id: "target-repo", type: "repository", label: "Application source", source: "owner/repo", enabled: true, schedule: "daily", status: "pending", history: [] },
    { id: "target-mendix", type: "mendix", label: "Mendix model", source: "CustomerApp.mpr", enabled: true, schedule: "manual", status: "pending", history: [] },
    { id: "target-outsystems", type: "outsystems", label: "OutSystems model", source: "CustomerPortal.json", enabled: true, schedule: "manual", status: "pending", history: [] },
  ];
  const targetData = {
    targets,
    summary: {
      status: "pending",
      target_count: 4,
      enabled_targets: 4,
      completed_targets: 0,
      partial_targets: 0,
      failed_targets: 0,
    },
  };

  await mockApi(page, false, null, null, targetData);
  await page.goto("/application.html?application=smoke-app");
  await expect(page.getByRole("heading", { name: "Application scan targets" })).toBeVisible();
  await expect(page.locator(".scan-target")).toHaveCount(4);
  await expect(page.locator("#hybrid-targets")).toContainText("Public website");
  await expect(page.locator("#hybrid-targets")).toContainText("Application source");
  await expect(page.locator("#hybrid-targets")).toContainText("Mendix model");
  await expect(page.locator("#hybrid-targets")).toContainText("OutSystems model");

  const urlRow = page.locator('[data-target-row="target-url"]');
  await urlRow.locator("details.target-edit > summary").click();
  await urlRow.locator("[data-target-label]").fill("Production web application");
  await urlRow.locator("[data-target-schedule]").selectOption("daily");
  const labelScheduleRequest = page.waitForRequest(request =>
    request.url().endsWith("/api/applications/smoke-app/targets/target-url") &&
    request.method() === "PATCH"
  );
  await urlRow.getByRole("button", { name: "Save settings" }).click();
  const labelSchedule = await labelScheduleRequest;
  expect(labelSchedule.postDataJSON()).toEqual({
    label: "Production web application",
    schedule: "daily",
  });
  await expect(page.locator('[data-target-row="target-url"]')).toContainText("Production web application");
  await expect(page.locator('[data-target-row="target-url"]')).toContainText("Daily");

  const repositoryRow = page.locator('[data-target-row="target-repo"]');
  await repositoryRow.locator("details.target-edit > summary").click();
  await expect(repositoryRow.locator("[data-target-schedule]")).toBeDisabled();
  await expect(repositoryRow.locator("[data-target-schedule]")).toHaveValue("daily");
  await expect(repositoryRow).toContainText("Repository schedules are managed by the installed GitHub Actions workflow");

  const mendixRow = page.locator('[data-target-row="target-mendix"]');
  await mendixRow.locator("details.target-edit > summary").click();
  await expect(mendixRow.locator("[data-target-schedule]")).toBeDisabled();
  await expect(mendixRow.locator("[data-target-schedule]")).toHaveValue("manual");

  const pauseRequest = page.waitForRequest(request =>
    request.url().endsWith("/api/applications/smoke-app/targets/target-repo") &&
    request.method() === "PATCH"
  );
  await page.locator('[data-target-row="target-repo"]').getByRole("button", { name: "Pause" }).click();
  expect((await pauseRequest).postDataJSON()).toEqual({ enabled: false });
  await expect(page.locator('[data-target-row="target-repo"]')).toContainText("Resume");

  const resumeRequest = page.waitForRequest(request =>
    request.url().endsWith("/api/applications/smoke-app/targets/target-repo") &&
    request.method() === "PATCH"
  );
  await page.locator('[data-target-row="target-repo"]').getByRole("button", { name: "Resume" }).click();
  expect((await resumeRequest).postDataJSON()).toEqual({ enabled: true });

  const outsystemsRow = page.locator('[data-target-row="target-outsystems"]');
  await outsystemsRow.locator("details.target-model-input > summary").click();
  await outsystemsRow.locator("textarea[data-target-model]").fill(JSON.stringify({ modules: [{ name: "Core" }] }));
  const modelScanRequest = page.waitForRequest(request =>
    request.url().endsWith("/api/applications/smoke-app/targets/target-outsystems/scan") &&
    request.method() === "POST"
  );
  await outsystemsRow.getByRole("button", { name: "Run scan" }).click();
  const modelScan = await modelScanRequest;
  expect(modelScan.postDataJSON()).toEqual({
    name: "target-outsystems",
    model: { modules: [{ name: "Core" }] },
  });

  const refreshedMendixRow = page.locator('[data-target-row="target-mendix"]');
  await refreshedMendixRow.locator("details.target-model-input > summary").click();
  await refreshedMendixRow.locator("textarea[data-target-model]").fill(JSON.stringify({ modules: [{ name: "Sales" }] }));
  const refreshedOutsystemsForAll = page.locator('[data-target-row="target-outsystems"]');
  await refreshedOutsystemsForAll.locator("details.target-model-input > summary").click();
  await refreshedOutsystemsForAll.locator("textarea[data-target-model]").fill(JSON.stringify({ modules: [{ name: "Core" }] }));
  const scanAllRequest = page.waitForRequest(request =>
    request.url().endsWith("/api/applications/smoke-app/targets/scan") &&
    request.method() === "POST"
  );
  await page.locator("#scanAllTargets").click();
  const scanAll = await scanAllRequest;
  expect(scanAll.postDataJSON().models).toEqual({
    "target-mendix": {
      name: "target-mendix",
      model: { modules: [{ name: "Sales" }] },
    },
    "target-outsystems": {
      name: "target-outsystems",
      model: { modules: [{ name: "Core" }] },
    },
  });

  const refreshedMendixForValidation = page.locator('[data-target-row="target-mendix"]');
  await refreshedMendixForValidation.locator("details.target-model-input > summary").click();
  await refreshedMendixForValidation.locator("textarea[data-target-model]").fill(JSON.stringify({ modules: [{ name: "Sales" }] }));
  const refreshedOutsystemsRow = page.locator('[data-target-row="target-outsystems"]');
  await refreshedOutsystemsRow.locator("details.target-model-input > summary").click();
  await refreshedOutsystemsRow.locator("textarea[data-target-model]").fill("");
  let blockedScanRequests = 0;
  page.on("request", request => {
    if (request.url().endsWith("/api/applications/smoke-app/targets/scan") && request.method() === "POST") {
      blockedScanRequests += 1;
    }
  });
  await page.locator("#scanAllTargets").click();
  await expect(page.locator("#targetFeedback")).toContainText("OutSystems model export target target-outsystems");
  await expect(page.locator("#targetFeedback")).toContainText("Paste the exported model JSON");
  expect(blockedScanRequests).toBe(0);
});

test("low-code health is separate from generic security and shows per-project coverage limits", async ({ page }) => {
  const lowCodeHealth = {
    score_version: "low-code-health/1",
    platform: "Mendix",
    comparison_group: "mendix:10.24.1",
    score: 72,
    grade: "C",
    status: "partial",
    formula: "Weighted mean of model evidence.",
    dimensions: {
      model_security: { score: 80, status: "measured", evidence_count: 1 },
      model_coverage: { score: 50, status: "partial", assessed_areas: 3, analysed_areas: 1 },
      platform_compatibility: { score: null, status: "unavailable" },
    },
    projects: [
      { path: "billing/Billing.mpr", health: { score: null, status: "unavailable", grade: null } },
      { path: "orders/Orders.mpr", health: { score: 72, status: "partial", grade: "C" } },
    ],
    limitations: ["billing/Billing.mpr: model export is unavailable."],
    comparison: { allowed: false, rule: "Complete measured evidence is required." },
  };
  await mockApi(page, false, null, null, { targets: [], summary: {} }, lowCodeHealth);
  await page.goto("/application.html?application=smoke-app");

  const health = page.locator(".low-code-health");
  await expect(health.getByRole("heading", { name: "Low-code platform health" })).toBeVisible();
  await expect(health).toContainText("72/100");
  await expect(health).toContainText("This is a separate model-health measure, not the generic application security score.");
  await expect(health).toContainText("Model security");
  await expect(health).toContainText("Model coverage");
  await expect(health).toContainText("Platform compatibility");
  await expect(health).toContainText("Per-project Mendix health");
  await expect(health).toContainText("billing/Billing.mpr");
  await expect(health).toContainText("Not scored");
  await expect(health).toContainText("unavailable");
  await expect(health).toContainText("not comparable yet");
});


test("mobile navigation opens, traps focus, and returns focus on Escape", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  await mockApi(page);
  await page.goto("/dashboard.html", { waitUntil: "networkidle" });
  const toggle = page.getByRole("button", { name: "Open navigation" });
  await toggle.focus();
  await page.keyboard.press("Enter");
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await expect(page.locator("#navDrawer a").first()).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(toggle).toBeFocused();
  await context.close();
});


test("New Scan validates the OutSystems JSON picker and shows upload progress and results", async ({ page }) => {
  await mockApi(page);
  await page.route("**/api/outsystems/analyze", async route => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().headers()["content-type"]).toContain("multipart/form-data");
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      success: true, application_id: "outsystems-smoke",
      application: { id: "outsystems-smoke", name: "Customer Portal", platform: "OutSystems", status: "analyzed", security: { findings: [], severity_counts: {}, total_findings: 0, risk_score: 0, risk_grade: "low", rules_evaluated: 0 } },
      model_statistics: {}, health: {},
    }) });
  });
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/index.html", { waitUntil: "networkidle" });
  const picker = page.getByLabel("Model export (JSON)");
  await picker.setInputFiles({ name: "invalid.json", mimeType: "application/json", buffer: Buffer.from("{ invalid") });
  await expect(page.getByRole("button", { name: "Analyze OutSystems model" })).toBeDisabled();
  await expect(page.getByRole("status").filter({ hasText: "not a valid OutSystems JSON export" })).toBeVisible();
  await picker.setInputFiles({ name: "model.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify({ modules: [] })) });
  await expect(page.getByText("JSON file looks valid and is ready to analyze.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Analyze OutSystems model" })).toBeEnabled();
  await page.getByRole("button", { name: "Analyze OutSystems model" }).click();
  await expect(page.getByText("OutSystems model analyzed. Application ID: outsystems-smoke")).toBeVisible();
  await expect(page.getByRole("button", { name: "Analyze OutSystems model" })).toBeEnabled();
  await expect(page.locator("body")).toHaveJSProperty("scrollWidth", 360);
});


test("System Summary has one accessible linkable domain tab strip at 360px", async ({ page }) => {
  await mockApi(page, false, null, null, { targets: [], summary: {} });
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/application.html?application=smoke-app", { waitUntil: "networkidle" });

  const tablist = page.getByRole("group", { name: "System Summary domains" });
  await expect(tablist.getByRole("link")).toHaveCount(5);
  await expect(tablist.getByRole("link", { name: "Summary" })).toHaveAttribute("aria-current", "page");
  await expect(tablist.getByRole("link", { name: "Maintainability" })).toHaveAttribute("href", "/application-health.html?application=smoke-app");
  await expect(tablist.getByRole("link", { name: "Architecture" })).toHaveAttribute("href", "/attack-surface.html?application=smoke-app");
  await expect(tablist.getByRole("link", { name: "Open source" })).toHaveAttribute("href", "/portfolio-open-source.html?application=smoke-app");
  await expect(page.locator("#navDrawer")).not.toContainText("This system");
  await expect(page.locator("#navDrawer .nav__link.is-active")).toContainText("Portfolio");

  await tablist.getByRole("link", { name: "Summary" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(tablist.getByRole("link", { name: "Security" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/system-security\.html\?application=smoke-app$/);
  await expect(page.getByRole("group", { name: "System Summary domains" }).getByRole("link", { name: "Security" })).toHaveAttribute("aria-current", "page");

  await page.getByRole("group", { name: "System Summary domains" }).getByRole("link", { name: "Open source" }).click();
  await expect(page).toHaveURL(/\/portfolio-open-source\.html\?application=smoke-app$/);
  await expect(page.getByRole("group", { name: "System Summary domains" }).getByRole("link", { name: "Open source" })).toHaveAttribute("aria-current", "page");
  await expect(page.locator("#navDrawer .nav__link.is-active")).toContainText("Portfolio");
  await expect(page.locator("body")).toHaveJSProperty("scrollWidth", 360);
});


test("Manage systems remains functional after Portfolio overview cleanup", async ({ page }) => {
  await mockApi(page);
  await page.goto("/manage-systems.html", { waitUntil: "networkidle" });
  await expect(page.getByRole("heading", { name: "Manage systems" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Return to Portfolio" })).toHaveAttribute("href", "/dashboard.html");
  await expect(page.locator(".applications-metrics")).toHaveCount(0);
  await expect(page.locator(".workflow-steps")).toHaveCount(0);
  await expect(page.getByText("Portfolio overview", { exact: true })).toHaveCount(0);
  await expect(page.locator(".applications-page .card__subtitle").filter({ hasText: /^\s*\d+ of \d+ scanned\./ })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Governed objectives" })).toBeVisible();

  await page.goto("/dashboard.html", { waitUntil: "networkidle" });
  await expect(page.getByRole("heading", { name: "Portfolio overview" })).toBeVisible();
  await expect(page.locator("#add-system")).toBeVisible();
  await expect(page.locator(".portfolio-preview")).toBeVisible();
});
