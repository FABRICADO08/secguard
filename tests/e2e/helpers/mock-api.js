export const pages = [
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

export async function mockApi(page, withFinding = false, portfolioSummary = null, openSourceOverview = null, hybridTargetData = { targets: [], summary: {} }, lowCodeHealth = null, findingCount = 1, repositoryCount = 0) {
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
    ["/api/repositories", {
      github_enabled: false,
      repositories: Array.from({ length: repositoryCount }, (_, index) => ({
        name: `owner/repo-${index + 1}`,
        display_name: `System ${index + 1}`,
        private: false,
        description: "",
        teams: [],
        can_trigger: false,
        latest_scan: null,
      })),
    }],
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
    ["/api/applications/smoke-app/findings", {
      findings: Array.from({ length: findingCount }, (_, index) =>
        index === 0 ? finding : {
          ...finding,
          id: `smoke-finding-${index + 1}`,
          title: `Smoke test finding ${String(index + 1).padStart(2, "0")}`,
          category: index % 2 === 0 ? "security" : "maintainability",
          location: `src/example-${index + 1}.py:12`,
        }
      ),
    }],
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
