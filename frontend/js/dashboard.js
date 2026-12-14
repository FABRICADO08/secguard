/*
|--------------------------------------------------------------------------
| Portfolio overview
|--------------------------------------------------------------------------
*/

const view = renderShell({
    scope: "portfolio",
    active: "overview",
    breadcrumbs: [{ text: "Portfolio" }],
    tools: `
        <a class="button button--ghost" href="/manage-systems.html">Manage systems</a>
        <a class="button" href="/index.html">New scan</a>
    `,
});

view.classList.add("portfolio-overview");

function portfolioHeading() {
    return `
        <header class="portfolio-heading">
            <div>
                <p class="portfolio-heading__eyebrow">PORTFOLIO / OVERVIEW</p>
                <h1>Portfolio overview</h1>
                <p>Understand your security posture across all your systems.</p>
            </div>
            <a class="portfolio-heading__link" href="/portfolio-security.html">Explore security <span aria-hidden="true">→</span></a>
        </header>
    `;
}

function emptyPortfolio() {
    return `
        ${portfolioHeading()}
        <div class="portfolio-empty-grid">
            <section class="card portfolio-welcome">
                <p class="portfolio-heading__eyebrow">YOUR SECURITY WORKSPACE</p>
                <h2>Start with a clear view of your portfolio.</h2>
                <p>Connect a system and run a scan to see its security rating, findings, and progress here.</p>
                <div class="portfolio-welcome__actions">
                    <a class="button" href="#add-system">Add a system</a>
                    <a class="button button--ghost" href="/index.html">Run a scan</a>
                </div>
            </section>
            <section class="card portfolio-next">
                <div class="card__head"><h2>Getting started</h2></div>
                <div class="portfolio-next__step"><span>1</span><div><strong>Connect a system</strong><p>Add a repository to your workspace.</p></div></div>
                <div class="portfolio-next__step"><span>2</span><div><strong>Run your first scan</strong><p>Discover findings and assess your security posture.</p></div></div>
                <div class="portfolio-next__step"><span>3</span><div><strong>Track your progress</strong><p>Review ratings and prioritize what needs attention.</p></div></div>
            </section>
        </div>
        ${addSystemCard()}
        <section class="card portfolio-preview" aria-label="Portfolio metrics">
            <div class="card__head"><div><h2>Portfolio at a glance</h2><p class="card__subtitle">Metrics will appear after your first analysis.</p></div></div>
            <div class="portfolio-preview__metrics">
                <div><span>Systems</span><strong>—</strong><small>Awaiting analysis</small></div>
                <div><span>Open findings</span><strong>—</strong><small>Awaiting analysis</small></div>
                <div><span>Critical + high</span><strong>—</strong><small>Awaiting analysis</small></div>
                <div><span>Security rating</span><strong>—</strong><small>Awaiting analysis</small></div>
            </div>
        </section>
    `;
}


/*
|--------------------------------------------------------------------------
| Rating history and "needs attention"
|--------------------------------------------------------------------------
*/

const COLUMN_COUNT = 10;
const FILTERS = [
    ["all", "All systems", () => true],
    ["attention", "Needs attention", system => acuteCount(system) > 0 || !isCompleteScan(system)],
    ["clean", "No critical or high (complete)", system => isCompleteScan(system) && acuteCount(system) === 0],
];

let filterKey = "all";
let activeTeamFilter = "all";
let activeSummary = null;


function acuteCount(system) {
    return Number(system.severity_counts?.critical || 0) + Number(system.severity_counts?.high || 0);
}


/* Portfolio history uses complete scans only; partial scans stay visible in coverage. */
function periodStart(months = periodMonths()) {
    const now = new Date();
    return new Date(now.getFullYear(), now.getMonth() - months + 1, 1);
}


function isCompleteScan(scan) {
    return !["partial", "failed", "cancelled", "unsupported", "unknown"]
        .includes(String(scan.status || "").toLowerCase());
}


function coverageLabel(scan) {
    const status = String(scan.status || "").toLowerCase();
    if (isCompleteScan(scan)) return "Complete";
    return status ? status.charAt(0).toUpperCase() + status.slice(1) : "Incomplete";
}


function dashboardEffectiveSystem(system) {
    if (isCompleteScan(system)) return { ...system, metrics_available: true };
    const baseline = [...(system.history || [])]
        .filter(isCompleteScan)
        .sort((left, right) => String(left.scan_date).localeCompare(String(right.scan_date)))
        .at(-1);
    if (!baseline) {
        return {
            ...system,
            metrics_available: false,
            risk_score: null,
            rating: null,
            total_findings: null,
            severity_counts: null,
            health: {},
            component_exposure: { available: false },
        };
    }

    const keys = ["critical", "high", "medium", "low", "informational"];
    const current = system.severity_counts || {};
    const previous = baseline.severity_counts || {};
    const severityCounts = Object.fromEntries(
        keys.map(key => [key, Math.max(Number(current[key] || 0), Number(previous[key] || 0))])
    );
    const riskScore = Math.max(Number(system.risk_score || 0), Number(baseline.risk_score || 0));
    return {
        ...system,
        metrics_available: true,
        risk_score: riskScore,
        rating: ratingFromScore(riskScore),
        total_findings: Object.values(severityCounts).reduce((sum, value) => sum + value, 0),
        severity_counts: severityCounts,
        health: baseline.health || {},
        maintainability: baseline.maintainability,
        component_exposure: baseline.component_exposure || { available: false },
    };
}


function ratingHistory(systems, months = periodMonths()) {
    const start = periodStart(months);
    const latest = new Map();
    const events = [];

    systems.forEach(system => {
        const history = [...(system.history || [])]
            .sort((left, right) => String(left.scan_date).localeCompare(String(right.scan_date)));
        const baseline = history
            .filter(scan => isCompleteScan(scan) && new Date(scan.scan_date) < start)
            .at(-1);
        if (baseline) latest.set(system.id, ratingFromScore(baseline.risk_score));
        history.filter(scan => isCompleteScan(scan) && new Date(scan.scan_date) >= start)
            .forEach(scan => events.push({
                at: scan.scan_date,
                system: system.id,
                rating: ratingFromScore(scan.risk_score),
            }));
    });

    events.sort((left, right) => String(left.at).localeCompare(String(right.at)));
    const baselineRatings = [...latest.values()];
    const points = baselineRatings.length
        ? [{ at: start.toISOString(), rating: baselineRatings.reduce((sum, value) => sum + value, 0) / baselineRatings.length }]
        : [];
    return points.concat(events.map(event => {
        latest.set(event.system, event.rating);
        const ratings = [...latest.values()];
        return {
            at: event.at,
            rating: ratings.reduce((sum, value) => sum + value, 0) / ratings.length,
        };
    }));
}


function monthLabels(months = periodMonths()) {
    const now = new Date();
    return Array.from({ length: months }, (_, index) => {
        const date = new Date(now.getFullYear(), now.getMonth() - months + index + 1, 1);
        return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}`;
    });
}


function monthlyActivity(systems, months = periodMonths()) {
    const labels = monthLabels(months);
    const values = Object.fromEntries(labels.map(month => [month, {
        scans: 0, new: 0, existing: 0, regressed: 0, resolved: 0, incomplete_scans: 0,
    }]));
    systems.forEach(system => {
        (system.history || []).forEach(scan => {
            const month = String(scan.scan_date || "").slice(0, 7);
            if (!values[month]) return;
            const activity = scan.activity || {};
            values[month].scans += 1;
            for (const key of ["new", "existing", "regressed", "resolved"]) {
                values[month][key] += Number(activity[key] || 0);
            }
            if (!isCompleteScan(scan)) values[month].incomplete_scans += 1;
        });
    });
    return labels.map(month => ({ month, ...values[month] }));
}



function monthlySeverity(systems, months = periodMonths()) {
    const labels = monthLabels(months);
    const start = periodStart(months);
    const latest = new Map();
    const events = Object.fromEntries(labels.map(month => [month, new Map()]));
    const keys = ["critical", "high", "medium", "low", "informational"];

    systems.forEach(system => {
        const history = [...(system.history || [])]
            .sort((left, right) => String(left.scan_date).localeCompare(String(right.scan_date)));
        const baseline = history
            .filter(scan => isCompleteScan(scan) && new Date(scan.scan_date) < start)
            .at(-1);
        if (baseline) latest.set(system.id, baseline.severity_counts || {});
        history.filter(scan => isCompleteScan(scan) && new Date(scan.scan_date) >= start)
            .forEach(scan => {
                const month = String(scan.scan_date || "").slice(0, 7);
                if (events[month]) events[month].set(system.id, scan.severity_counts || {});
            });
    });

    return labels.map(month => {
        for (const [systemId, counts] of events[month]) latest.set(systemId, counts);
        const totals = Object.fromEntries(keys.map(key => [key, 0]));
        latest.forEach(counts => {
            keys.forEach(key => { totals[key] += Number(counts[key] || 0); });
        });
        return { month, ...totals };
    });
}


function monthlySeverityDeltas(systems, months = periodMonths()) {
    const labels = monthLabels(months);
    const values = Object.fromEntries(labels.map(month => [month, {
        critical: 0, high: 0, medium: 0, low: 0, informational: 0,
    }]));
    systems.forEach(system => {
        (system.history || []).forEach(scan => {
            if (!isCompleteScan(scan)) return;
            const month = String(scan.scan_date || "").slice(0, 7);
            if (!values[month]) return;
            const deltas = scan.severity_deltas || {};
            for (const key of ["critical", "high", "medium", "low", "informational"]) {
                values[month][key] += Number(deltas[key] || 0);
            }
        });
    });
    return labels.map(month => ({ month, ...values[month] }));
}


function severityDeltaTable(items) {
    const format = value => value > 0 ? `+${value}` : String(value);
    return `
        <div class="table-wrap">
            <table class="data data--compact">
                <thead><tr><th>Month</th><th>Critical Δ</th><th>High Δ</th><th>Medium Δ</th><th>Low Δ</th><th>Informational Δ</th></tr></thead>
                <tbody>
                    ${items.map(item => `
                        <tr>
                            <td>${escapeHtml(item.month)}</td>
                            <td>${format(item.critical)}</td>
                            <td>${format(item.high)}</td>
                            <td>${format(item.medium)}</td>
                            <td>${format(item.low)}</td>
                            <td>${format(item.informational)}</td>
                        </tr>
                    `).join("")}
                </tbody>
            </table>
        </div>
    `;
}


function dimensionValue(scan, dimension) {
    if (dimension === "maintainability") {
        const healthScore = scan.health?.maintainability?.score;
        if (healthScore !== null && healthScore !== undefined) return Number(healthScore);
        return scan.maintainability === null || scan.maintainability === undefined
            ? null
            : Number(scan.maintainability) * 20;
    }
    const score = scan.health?.[dimension]?.score;
    return score === null || score === undefined ? null : Number(score);
}


function monthlyDimensions(systems, months = periodMonths()) {
    const labels = monthLabels(months);
    const start = periodStart(months);
    const dimensions = ["overall", "security", "open_source", "maintainability"];
    const latest = new Map();
    const events = Object.fromEntries(labels.map(month => [month, new Map()]));

    systems.forEach(system => {
        const history = [...(system.history || [])]
            .sort((left, right) => String(left.scan_date).localeCompare(String(right.scan_date)));
        const baseline = history
            .filter(scan => isCompleteScan(scan) && new Date(scan.scan_date) < start)
            .at(-1);
        if (baseline) latest.set(system.id, Object.fromEntries(
            dimensions.map(dimension => [dimension, dimensionValue(baseline, dimension)])
        ));
        history.filter(scan => isCompleteScan(scan) && new Date(scan.scan_date) >= start)
            .forEach(scan => {
                const month = String(scan.scan_date || "").slice(0, 7);
                if (events[month]) events[month].set(system.id, scan);
            });
    });

    return labels.map(month => {
        for (const [systemId, scan] of events[month]) {
            latest.set(systemId, Object.fromEntries(
                dimensions.map(dimension => [dimension, dimensionValue(scan, dimension)])
            ));
        }
        const averages = {};
        dimensions.forEach(dimension => {
            const scores = [...latest.values()]
                .map(values => values[dimension])
                .filter(value => value !== null && value !== undefined && Number.isFinite(value));
            averages[dimension] = scores.length
                ? Math.round(scores.reduce((sum, value) => sum + value, 0) / scores.length)
                : 0;
        });
        return { month, ...averages };
    });
}


function filteredSystems(systems, term = "") {
    const filter = FILTERS.find(entry => entry[0] === filterKey) || FILTERS[0];
    const needle = term.trim().toLowerCase();
    return systems
        .map(dashboardEffectiveSystem)
        .filter(system => filter[2](system))
        .filter(teamFilterMatches)
        .filter(system =>
            !needle ||
            String(system.name).toLowerCase().includes(needle) ||
            String(system.url || "").toLowerCase().includes(needle))
        .sort((left, right) =>
            Number(right.metrics_available === false) - Number(left.metrics_available === false) ||
            Number(right.risk_score || 0) - Number(left.risk_score || 0) ||
            Number(right.severity_counts?.critical || 0) - Number(left.severity_counts?.critical || 0) ||
            Number(right.severity_counts?.high || 0) - Number(left.severity_counts?.high || 0) ||
            String(left.name).localeCompare(String(right.name))
        );
}



function teamFilterMatches(system) {
    if (activeTeamFilter === "all") return true;
    const ids = system.team_ids || [];
    if (activeTeamFilter === "unassigned") return ids.length === 0;
    if (activeTeamFilter.startsWith("team:")) return ids.includes(activeTeamFilter.slice(5));
    if (activeTeamFilter.startsWith("unit:")) {
        const unit = activeTeamFilter.slice(5);
        const teamIds = (activeSummary?.teams || [])
            .filter(team => team.business_unit === unit)
            .map(team => team.id);
        return teamIds.some(id => ids.includes(id));
    }
    return true;
}

function teamFilterOptions(teams) {
    const units = [...new Set(teams.map(team => team.business_unit).filter(Boolean))].sort();
    const teamOptions = teams.filter(team => team.id !== "unassigned").map(team =>
        '<option value="team:' + escapeHtml(team.id) + '">' + escapeHtml(team.name) + '</option>'
    ).join("");
    const unitOptions = units.map(unit =>
        '<option value="unit:' + escapeHtml(unit) + '">Business unit: ' + escapeHtml(unit) + '</option>'
    ).join("");
    return '<option value="all">All teams and units</option>' + teamOptions + unitOptions
        + '<option value="unassigned">Unassigned systems</option>';
}

function updatePdfExport() {
    const link = document.getElementById("exportPdf");
    if (!link) return;
    const params = new URLSearchParams({ filter: filterKey, months: String(periodMonths()) });
    const search = document.getElementById("systemSearch")?.value?.trim();
    if (search) params.set("search", search);
    if (activeTeamFilter.startsWith("team:")) params.set("team", activeTeamFilter.slice(5));
    if (activeTeamFilter.startsWith("unit:")) params.set("unit", activeTeamFilter.slice(5));
    if (activeTeamFilter === "unassigned") params.set("unassigned", "true");
    link.href = "/api/reports/portfolio.pdf?" + params.toString();
}

function dashboardTotals(systems) {
    const severity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    systems.forEach(system => {
        Object.keys(severity).forEach(key => {
            severity[key] += Number(system.severity_counts?.[key] || 0);
        });
    });
    const measured = systems.filter(system => system.metrics_available !== false);
    const ratings = measured
        .map(system => Number(system.rating))
        .filter(value => Number.isFinite(value));
    return {
        systems: systems.length,
        measured: measured.length,
        unknown: systems.length - measured.length,
        findings: measured.reduce((sum, system) => sum + Number(system.total_findings || 0), 0),
        overdue: measured.reduce((sum, system) => sum + Number(system.overdue || 0), 0),
        severity,
        rating: ratings.length
            ? Math.round(ratings.reduce((sum, value) => sum + value, 0) / ratings.length * 10) / 10
            : null,
    };
}


function dashboardCsvRows(systems, term) {
    const generated = new Date().toISOString();
    const freshness = systems.map(system => String(system.scan_date || "")).filter(Boolean).sort().at(-1) || "No scan data";
    const filterLabel = FILTERS.find(entry => entry[0] === filterKey)?.[1] || "All systems";
    const headers = [
        "System", "URL", "Platform", "Last scan", "Coverage", "Risk score",
        "Overall health", "Security health", "Open-source health", "Maintainability health",
        "Security rating", "Open findings", "Critical", "High", "Medium", "Low", "Informational", "New", "Persistent",
        "Regressed", "Resolved", "Generated at", "Reporting period", "System filter",
        "Search", "Portfolio data freshness", "Metric definitions",
    ];
    const definitions = "Risk score 0-100 (higher is worse); ranking is worst-first by risk score, then critical/high counts, then system name; trend baselines use complete scans only.";
    return [
        headers,
        ...systems.map(system => [
            system.name, system.url || "", platformLabel(system.platform), system.scan_date || "",
            coverageLabel(system), system.risk_score ?? "",
            system.health?.overall?.score ?? "",
            system.health?.security?.score ?? "",
            system.health?.open_source?.score ?? "",
            system.health?.maintainability?.score ?? "",
            system.metrics_available === false ? "" : system.rating,
            system.metrics_available === false ? "" : system.total_findings,
            system.severity_counts?.critical ?? "",
            system.severity_counts?.high ?? "",
            system.severity_counts?.medium ?? "",
            system.severity_counts?.low ?? "",
            system.severity_counts?.informational ?? system.severity_counts?.info ?? "",
            system.metrics_available === false ? "" : system.activity.new,
            system.metrics_available === false ? "" : system.activity.existing,
            system.metrics_available === false ? "" : system.activity.regressed,
            system.metrics_available === false ? "" : system.activity.resolved,
            generated, periodLabel(), filterLabel, term, freshness, definitions,
        ]),
    ];
}


function updateDashboardCharts(systems, term) {
    const totals = dashboardTotals(systems);
    const acute = totals.severity.critical + totals.severity.high;
    document.getElementById("kpiFindings").textContent = totals.findings;
    document.getElementById("kpiAcute").textContent = acute;
    document.getElementById("kpiOverdue").textContent = totals.overdue;
    document.getElementById("kpiRating").innerHTML = totals.rating === null
        ? '<span class="muted">Unavailable</span>'
        : ratingMarkup(totals.rating);
    document.getElementById("kpiFindingsLabel").textContent =
        "open across " + totals.measured + " measured systems" +
        (totals.unknown ? " · " + totals.unknown + " without a complete baseline" : "");
    document.getElementById("attentionContainer").innerHTML = attentionCard(systems);

    const ratingPoints = ratingHistory(systems);
    document.getElementById("ratingTrend").innerHTML = ratingChart(ratingPoints);
    document.getElementById("ratingTrendNote").textContent =
        ratingPoints.length
            ? `${periodLabel()} · complete scans only · includes the latest complete pre-period baseline and updates at each scan event.`
            : "No complete scan history is available in this period.";

    const dimensions = monthlyDimensions(systems);
    const hasDimensionData = systems.some(system =>
        (system.history || []).some(scan =>
            isCompleteScan(scan) &&
            ["overall", "security", "open_source", "maintainability"].some(dimension => dimensionValue(scan, dimension) !== null)
        )
    );
    document.getElementById("dimensionTrend").innerHTML = hasDimensionData ? barChart(
        [
            { name: "Overall", color: "#174ea6", values: dimensions.map(item => item.overall) },
            { name: "Security", color: "#b45309", values: dimensions.map(item => item.security) },
            { name: "Open source", color: "#0f766e", values: dimensions.map(item => item.open_source) },
            { name: "Maintainability", color: "#6d28d9", values: dimensions.map(item => item.maintainability) },
        ],
        dimensions.map(item => item.month),
        { title: "Portfolio health dimension scores over time (0–100)" }
    ) : '<p class="muted">Health dimension history is unavailable for the selected systems and period.</p>';

    const severity = monthlySeverity(systems);
    document.getElementById("severityTrend").innerHTML = barChart(
        [
            { name: "Critical", color: "#b91c1c", values: severity.map(item => item.critical) },
            { name: "High", color: "#b45309", values: severity.map(item => item.high) },
            { name: "Medium", color: "#ca8a04", values: severity.map(item => item.medium) },
            { name: "Low", color: "#64748b", values: severity.map(item => item.low) },
            { name: "Informational", color: "#94a3b8", values: severity.map(item => item.informational) },
        ],
        severity.map(item => item.month),
        { title: "Monthly severity counts for the selected portfolio" }
    );
    const severityDeltas = monthlySeverityDeltas(systems);
    document.getElementById("severityDeltaTable").innerHTML = severityDeltaTable(severityDeltas);

    const activity = monthlyActivity(systems);
    const categories = activity.map(item => item.month);
    document.getElementById("movementTrend").innerHTML = barChart(
        [
            { name: "New", color: "#b45309", values: activity.map(item => item.new) },
            { name: "Persistent", color: "#64748b", values: activity.map(item => item.existing) },
            { name: "Regressed", color: "#b91c1c", values: activity.map(item => item.regressed) },
            { name: "Resolved", color: "#15803d", values: activity.map(item => item.resolved) },
        ],
        categories,
        { title: "Monthly finding movement" }
    );
    document.getElementById("activityTrend").innerHTML = barChart(
        [
            { name: "Scans", color: "#174ea6", values: activity.map(item => item.scans) },
            { name: "Remediated findings", color: "#15803d", values: activity.map(item => item.resolved) },
            { name: "Incomplete scans", color: "#b45309", values: activity.map(item => item.incomplete_scans) },
        ],
        categories,
        { title: "Monthly scan and remediation activity" }
    );
    const partial = activity.reduce((sum, item) => sum + item.incomplete_scans, 0);
    document.getElementById("dashboardCoverageNote").textContent =
        `${periodLabel()} · ${partial} incomplete scans are shown separately and excluded from score and finding-resolution comparisons.`;

    const pdf = document.getElementById("exportPdf");
    const params = new URLSearchParams({
        filter: filterKey,
        search: term,
        months: String(periodMonths()),
    });
    pdf.href = "/api/reports/portfolio.pdf?" + params.toString();
}


function attentionItem(system) {
    const delta = Object.values(system.severity_deltas || {})
        .reduce((sum, value) => sum + value, 0);
    const change = delta > 0 ? `${delta} more since the last scan` : delta < 0 ? `${-delta} fewer since the last scan` : "no change since the last scan";

    return `
        <a class="attention__item"
            href="/system-security.html?application=${encodeURIComponent(system.id)}">
            <span class="row-title">${escapeHtml(system.name)}</span>
            <span class="row-meta">
                ${!isCompleteScan(system) ? "Incomplete scan coverage · " : ""}
                ${system.metrics_available === false ? "No complete baseline · " : ""}
                ${system.severity_counts?.critical || 0} critical, ${system.severity_counts?.high || 0} high · ${escapeHtml(change)}
            </span>
        </a>
    `;
}


function attentionCard(systems) {
    const worst = systems
        .filter(system => acuteCount(system) > 0 || !isCompleteScan(system))
        .sort((left, right) =>
            Number(right.metrics_available === false) - Number(left.metrics_available === false) ||
            Number(!isCompleteScan(right)) - Number(!isCompleteScan(left)) ||
            (right.severity_counts?.critical || 0) - (left.severity_counts?.critical || 0) ||
            acuteCount(right) - acuteCount(left))
        .slice(0, 4);

    return `
        <section class="card">
            <div class="card__head"><h2>Needs attention</h2></div>
            <p class="card__subtitle">Systems with critical/high findings or incomplete scan coverage.</p>
            ${worst.length
                ? worst.map(attentionItem).join("")
                : '<p class="muted">No system has critical/high findings or incomplete scan coverage.</p>'}
        </section>
    `;
}


function filterChips() {
    return FILTERS.map(([key, label]) => `
        <button class="chip ${key === filterKey ? "is-selected" : ""}" type="button"
            data-filter="${key}" aria-pressed="${key === filterKey}">${escapeHtml(label)}</button>
    `).join("");
}


function systemRow(system) {
    const link = `/system-security.html?application=${encodeURIComponent(system.id)}`;
    const coverage = isCompleteScan(system)
        ? '<span class="pill pill--met">Complete</span>'
        : `<span class="pill pill--missed">${escapeHtml(coverageLabel(system))}</span>`;
    const metrics = system.metrics_available !== false;

    return `
        <tr class="row-${system.severity_counts?.critical ? "critical" : system.severity_counts?.high ? "high" : "low"}">
            <td data-label="System">
                <div>
                    <a class="row-title" href="${link}">${escapeHtml(system.name)}</a>
                    <div class="row-meta mono">${escapeHtml(system.url || "")}</div>
                </div>
            </td>
            <td data-label="Platform"><span class="pill">${escapeHtml(platformLabel(system.platform))}</span></td>
            <td data-label="Last scan">${escapeHtml(formatDate(system.scan_date))}</td>
            <td data-label="Coverage">${coverage}</td>
            <td data-label="Risk score">${metrics ? `<strong>${Number(system.risk_score || 0)}</strong> / 100` : '<span class="muted">Unavailable</span>'}</td>
            <td data-label="Security rating">${metrics ? ratingMarkup(system.rating) : '<span class="muted">Unavailable</span>'}</td>
            <td data-label="Findings">
                ${metrics ? `<strong>${system.total_findings}</strong> ${deltaMarkup(Object.values(system.severity_deltas || {}).reduce((sum, value) => sum + value, 0))}` : '<span class="muted">Unavailable</span>'}
            </td>
            <td data-label="Severity">${metrics ? severityChips(system.severity_counts) : '<span class="muted">Unavailable</span>'}</td>
            <td data-label="Objectives">${objectivesPill(system.objectives)}</td>
            <td data-label="Actions">
                <button class="button button--danger" data-delete="${escapeHtml(system.id)}" type="button">Delete</button>
            </td>
        </tr>
    `;
}

function addSystemCard() {
    return `
        <section class="card" id="add-system">
            <div class="card__head"><h2>Add a system</h2></div>
            <p class="card__subtitle">Connect a GitHub repository to start monitoring it.</p>
            <form id="addSystemForm" class="toolbar">
                <div class="field">
                    <label for="systemUrl">GitHub repository URL</label>
                    <input type="url" id="systemUrl" placeholder="https://github.com/owner/repository" required autocomplete="url">
                </div>
                <button class="button" type="submit" id="addSystemButton">Add system</button>
            </form>
            <div id="addSystemNotice" aria-live="polite"></div>
        </section>
    `;
}


async function submitAddSystem(event) {
    event.preventDefault();

    const input = document.getElementById("systemUrl");
    const button = document.getElementById("addSystemButton");
    const notice = document.getElementById("addSystemNotice");

    button.disabled = true;
    notice.innerHTML = "";

    try {
        const result = await registerRepository(input.value.trim());

        notice.innerHTML = registrationNoticeHtml(result);
        input.value = "";
    } catch (error) {
        notice.innerHTML = `<div class="notice notice--error">${escapeHtml(error.message)}</div>`;
    }

    button.disabled = false;
}


/* Met or missed against the shared objectives; a dash when none could be measured. */
function objectivesPill(status) {
    if (!status || status.met === null || status.met === undefined) {
        return '<span class="muted">-</span>';
    }

    if (status.met) {
        return '<span class="pill pill--met">Met</span>';
    }

    const missed = status.results.filter(result => result.met === false);

    return `<span class="pill pill--missed">Missed ${missed.length}</span>`;
}


function teamRow(team) {
    const counts = team.severity_counts;
    const objectives = team.objectives || { total: 0, met: 0, missed: 0, unmeasured: 0 };
    const objectiveLabel = objectives.total
        ? `${objectives.met}/${objectives.total} met${objectives.missed ? ` · ${objectives.missed} missed` : ""}${objectives.unmeasured ? ` · ${objectives.unmeasured} unmeasured` : ""}`
        : "—";
    const score = value => Number.isFinite(value) ? value.toFixed(1) : "—";
    return `
        <tr>
            <td>${escapeHtml(team.name)}${team.business_unit ? ` <span class="muted">${escapeHtml(team.business_unit)}</span>` : ""}</td>
            <td>${team.owner ? escapeHtml(team.owner) : '<span class="muted">Unassigned</span>'}</td>
            <td>${team.systems}</td>
            <td>${team.measured_systems}/${team.systems}</td>
            <td>${team.findings ?? counts.critical + counts.high + counts.medium + counts.low + counts.info}</td>
            <td>${counts.critical + counts.high}</td>
            <td>${score(team.risk_score)}</td>
            <td>${score(team.health_score)}</td>
            <td>${score(team.maintainability_score)}</td>
            <td>${objectiveLabel}</td>
            <td>${team.overdue}</td>
        </tr>
    `;
}

/* Findings and deadlines per team, worst first; hidden until a team owns a system. */
function teamCard(teams) {
    const owning = teams
        .filter(team => team.systems > 0)
        .sort((left, right) => right.overdue - left.overdue || right.severity_counts.critical - left.severity_counts.critical);

    if (!owning.length) {
        return "";
    }

    return `
        <section class="card">
            <div class="card__head"><h2>Teams</h2><a class="chip" href="/settings.html">Manage teams</a></div>
            <div class="table-wrap">
                <table class="data">
                    <thead><tr><th>Team / business unit</th><th>Accountable owner</th><th>Systems</th><th>Measured</th><th>Findings</th><th>Critical + High</th><th>Avg risk</th><th>Avg health</th><th>Avg maintainability</th><th>Objectives</th><th>Past deadline</th></tr></thead>
                    <tbody>${owning.map(teamRow).join("")}</tbody>
                </table>
            </div>
        </section>
    `;
}


function render(summary) {
    activeSummary = summary;
    view.innerHTML = `
        ${portfolioHeading()}
        <div class="kpi-grid">
            <section class="card span-3">
                <p class="card__title">Findings</p>
                <div class="kpi"><div><div class="kpi__value" id="kpiFindings">0</div><div class="kpi__label" id="kpiFindingsLabel">open across 0 systems</div></div></div>
            </section>
            <section class="card span-3">
                <p class="card__title">Critical + High</p>
                <div class="kpi"><div><div class="kpi__value" id="kpiAcute">0</div><div class="kpi__label">need attention</div></div></div>
            </section>
            <section class="card span-3">
                <p class="card__title">Past deadline</p>
                <div class="kpi"><div><div class="kpi__value" id="kpiOverdue">0</div><div class="kpi__label">findings overdue</div></div></div>
            </section>
            <section class="card span-3">
                <p class="card__title">Portfolio security rating</p>
                <div class="kpi"><div id="kpiRating">${ratingMarkup(5)}<div class="kpi__label">average of selected systems</div></div></div>
            </section>
        </div>

        <div class="grid-two grid-two--wide">
            <section class="card">
                <div class="card__head"><h2>Portfolio security rating</h2><span class="muted">${escapeHtml(periodLabel())}</span></div>
                <div id="ratingTrend"></div>
                <p class="card__subtitle" id="ratingTrendNote"></p>
            </section>
            <div id="attentionContainer"></div>
        </div>

        <section class="card">
            <div class="card__head"><h2>Health dimensions</h2><span class="muted">${escapeHtml(periodLabel())}</span></div>
            <p class="card__subtitle">Average latest known score per selected system. All four dimensions use the measured 0–100 health score when available.</p>
            <div id="dimensionTrend"></div>
        </section>

        <section class="card">
            <div class="card__head"><h2>Severity posture and deltas</h2><span class="muted">${escapeHtml(periodLabel())}</span></div>
            <p class="card__subtitle">Severity posture carries forward the latest complete scan; deltas compare complete scans only.</p>
            <div id="severityTrend"></div>
            <div id="severityDeltaTable"></div>
        </section>

        <div class="grid-two grid-two--wide">
            <section class="card">
                <div class="card__head"><h2>Finding movement</h2><span class="muted">${escapeHtml(periodLabel())}</span></div>
                <div id="movementTrend"></div>
                <p class="card__subtitle">Persistent means present in both complete scans; regressions are severity increases.</p>
            </section>
            <section class="card">
                <div class="card__head"><h2>Monthly scan and remediation activity</h2><span class="muted">${escapeHtml(periodLabel())}</span></div>
                <div id="activityTrend"></div>
                <p class="card__subtitle" id="dashboardCoverageNote"></p>
            </section>
        </div>

        <div id="teamContainer">${teamCard(summary.teams || [])}</div>
        ${addSystemCard()}

        <section class="card">
            ${systemsCardHeader(
                `<div class="filter-chips" role="group" aria-label="Filter systems">${filterChips()}</div>
                 <label class="field"><span>Team / business unit</span><select id="teamFilter">${teamFilterOptions(summary.teams || [])}</select></label>
                 <a class="chip" href="/portfolio-security.html">Security view</a>
                 <button class="chip" type="button" id="exportCsv">Export CSV</button>
                 <a class="chip" id="exportPdf" href="/api/reports/portfolio.pdf?filter=all&months=12">Export PDF</a>`
            )}
            <p class="card__subtitle">Ranking: highest risk score first, then critical findings, then high findings, then system name. Partial scans are labelled and excluded from historical comparisons.</p>
            <div class="table-wrap">
                <table class="data">
                    <thead><tr>
                        <th>System</th><th>Platform</th><th>Last scan</th><th>Coverage</th>
                        <th>Risk score</th><th>Security rating</th><th>Findings</th>
                        <th>Severity</th><th>Objectives</th><th></th>
                    </tr></thead>
                    <tbody id="systemRows"></tbody>
                </table>
            </div>
        </section>
    `;

    const rows = document.getElementById("systemRows");
    const search = document.getElementById("systemSearch");
    const paint = bindSearchableRows({
        rows,
        search,
        select: term => filteredSystems(summary.systems, term),
        render: systemRow,
        emptyRow: `<tr><td colspan="${COLUMN_COUNT}" class="empty">No system matches this filter.</td></tr>`,
        afterRender: (matching, term) => {
            updateDashboardCharts(matching, term);
            document.getElementById("teamContainer").innerHTML =
                filterKey === "all" && !term && activeTeamFilter === "all" ? teamCard(summary.teams || []) : "";
            updatePdfExport();
        },
    });
    document.getElementById("addSystemForm").addEventListener("submit", submitAddSystem);
    document.getElementById("teamFilter").addEventListener("change", event => {
        activeTeamFilter = event.target.value;
        paint();
    });
    updatePdfExport();
    view.querySelector(".filter-chips").addEventListener("click", event => {
        const chip = event.target.closest("[data-filter]");
        if (!chip) return;
        filterKey = chip.dataset.filter;
        view.querySelectorAll("[data-filter]").forEach(item => {
            item.classList.toggle("is-selected", item === chip);
            item.setAttribute("aria-pressed", String(item === chip));
        });
        paint();
    });

    document.getElementById("exportCsv").addEventListener("click", () => {
        const term = search.value.trim();
        downloadCsv("secguard-portfolio.csv", dashboardCsvRows(filteredSystems(summary.systems, term), term));
    });
    window.addEventListener("periodchange", paint);

    rows.addEventListener("click", async event => {
        const button = event.target.closest("[data-delete]");
        if (!button) return;
        const system = summary.systems.find(entry => entry.id === button.dataset.delete);
        if (!system) return;
        const confirmation = system.scan_count > 1
            ? `Delete this system and all ${system.scan_count} of its scans?`
            : "Delete this system and its findings?";
        if (!window.confirm(confirmation)) return;
        button.disabled = true;
        try {
            await deleteSystem(system);
            load();
        } catch (error) {
            button.disabled = false;
            window.alert(error.message || "Delete failed.");
        }
    });

}

async function load() {
    view.innerHTML = '<div class="card empty">Loading portfolio…</div>';

    try {
        const summary = await getJson("/api/portfolio/summary");

        if (!summary.systems.length) {
            view.innerHTML = emptyPortfolio();
            document.getElementById("addSystemForm")
                ?.addEventListener("submit", submitAddSystem);

            return;
        }

        render(summary);
    } catch (error) {
        renderLoadError(view, error, "Could not load portfolio.");
    }
}


load();
