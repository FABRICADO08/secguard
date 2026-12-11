/*
|--------------------------------------------------------------------------
| Portfolio security
|--------------------------------------------------------------------------
| Findings trend across the whole portfolio plus the per-system ranking.
*/

const view = renderShell({
    scope: "portfolio",
    active: "security",
    breadcrumbs: [
        { text: "Portfolio", href: "/dashboard.html" },
        { text: "Security" },
    ],
});


let summary = null;

view.classList.add("portfolio-overview", "portfolio-security");

function securityHeading() {
    return `
        <header class="portfolio-heading">
            <div>
                <p class="portfolio-heading__eyebrow">PORTFOLIO / SECURITY</p>
                <h1>Security overview</h1>
                <p>Track findings, understand risk, and focus on the systems that need attention.</p>
            </div>
            <a class="portfolio-heading__link" href="/dashboard.html">Portfolio overview <span aria-hidden="true">→</span></a>
        </header>
    `;
}

function emptySecurity() {
    return `
        ${securityHeading()}
        <div class="portfolio-empty-grid">
            <section class="card portfolio-welcome">
                <p class="portfolio-heading__eyebrow">SECURITY INSIGHTS</p>
                <h2>See where your security risks stand.</h2>
                <p>Once a system has been analyzed, this view will show your findings trends and severity breakdown.</p>
                <div class="portfolio-welcome__actions">
                    <a class="button" href="/applications.html">Add a system</a>
                    <a class="button button--ghost" href="/index.html">Run a scan</a>
                </div>
            </section>
            <section class="card portfolio-next">
                <div class="card__head"><h2>What you can track</h2></div>
                <div class="security-insight"><strong>Findings over time</strong><p>See new, existing, and resolved findings across your portfolio.</p></div>
                <div class="security-insight"><strong>Risk by severity</strong><p>Identify critical and high findings that need attention.</p></div>
                <div class="security-insight"><strong>System ratings</strong><p>Compare security posture across analyzed systems.</p></div>
            </section>
        </div>
    `;
}

function trendChart(trend) {
    const months = trend.slice(-periodMonths());

    return barChart(
        [
            {
                name: "New findings",
                color: "#1665d8",
                values: months.map(entry => entry.new),
            },
            {
                name: "Existing findings",
                color: "#a9c6f5",
                values: months.map(entry => entry.existing),
            },
            {
                name: "Regressed findings",
                color: "#b45309",
                values: months.map(entry => entry.regressed || 0),
            },
            {
                name: "Resolved findings",
                color: "#2e9e5b",
                values: months.map(entry => entry.resolved),
            },
            {
                name: "Partial scans",
                color: "#d97706",
                values: months.map(entry => entry.partial_scans || 0),
            },
        ],
        months.map(entry => monthLabel(entry.month)),
        { title: "Findings per month" }
    );
}


function coverageSummary(trend) {
    const months = trend.slice(-periodMonths());
    const partial = months.reduce((total, entry) => total + (entry.partial_scans || 0), 0);
    return partial
        ? `${partial} partial scan${partial === 1 ? "" : "s"} in this period. Missing findings in partial scans are not counted as resolved; severity reductions are not treated as improvements.`
        : "No partial scans recorded in this period. Comparisons use the latest complete scan as the baseline.";
}


function severityChart(counts) {
    return barChart(
        [
            {
                name: "Open findings",
                color: "#1665d8",
                values: ["critical", "high", "medium", "low"].map(
                    severity => counts[severity] || 0
                ),
            },
        ],
        ["Critical", "High", "Medium", "Low"],
        { title: "Open findings by severity" }
    );
}


function systemRow(system) {
    const link = `/system-security.html?application=${encodeURIComponent(
        system.id
    )}`;

    const counts = system.severity_counts || {};
    const deltas = system.severity_deltas || {};
    const incomplete = ["partial", "failed", "cancelled", "unsupported", "unknown"]
        .includes(String(system.status || "").toLowerCase());
    const coverage = incomplete
        ? `<span class="coverage-status coverage-status--partial">${escapeHtml(String(system.status || "Incomplete"))}</span>`
        : '<span class="coverage-status coverage-status--complete">Complete</span>';

    const cell = severity => `
        <td data-label="${titleCase(severity)}">
            ${system.metrics_available === false ? "Unavailable" : counts[severity] ?? 0}
            ${system.metrics_available === false ? "" : deltaMarkup(deltas[severity])}
        </td>
    `;

    return `
        <tr class="row-${
            counts.critical ? "critical" : counts.high ? "high" : "low"
        }">
            <td data-label="System">
                <a class="row-title" href="${link}">
                    ${escapeHtml(system.name)}
                </a>
            </td>
            <td data-label="Scan date">
                ${escapeHtml(formatDate(system.scan_date))}
            </td>
            <td data-label="Rating">${system.metrics_available === false ? '<span class="muted">Unavailable</span>' : ratingMarkup(system.rating)}</td>
            <td data-label="Risk score">
                ${system.metrics_available === false ? '<span class="muted">Unavailable</span>' : Number(system.risk_score || 0)}
                ${system.metrics_available === false ? "" : system.risk_score_delta === null ? '<span class="muted">No baseline</span>' : deltaMarkup(system.risk_score_delta)}
            </td>
            <td data-label="Components">
                ${system.metrics_available === false ? "Unavailable" : system.component_exposure?.available ? Number(system.component_exposure.components || 0) : "Unknown"}
                ${system.metrics_available === false ? "" : system.component_delta ? deltaMarkup(system.component_delta.components) : '<span class="muted">—</span>'}
            </td>
            <td data-label="Findings">
                <strong>${system.metrics_available === false ? "Unavailable" : system.total_findings}</strong>
            </td>
            <td data-label="Coverage">${coverage}</td>
            ${cell("critical")}
            ${cell("high")}
            ${cell("medium")}
            ${cell("low")}
        </tr>
    `;
}


function exportRows() {
    return [
        [
            "System",
            "URL",
            "Platform",
            "Scan date",
            "History available from",
            "Retained scans",
            "Rating",
            "Risk score",
            "Risk score delta",
            "Components",
            "Component delta",
            "Findings",
            "Scan coverage",
            "Comparison baseline",
            "Critical",
            "High",
            "Medium",
            "Low",
        ],
        ...summary.systems.map(system => [
            system.name,
            system.url,
            platformLabel(system.platform),
            system.scan_date,
            system.history_start,
            system.scan_count,
            system.metrics_available === false ? "" : system.rating,
            system.metrics_available === false ? "" : system.risk_score,
            system.metrics_available === false ? "" : system.risk_score_delta ?? "",
            system.metrics_available === false || !system.component_exposure?.available ? "" : system.component_exposure.components,
            system.metrics_available === false ? "" : system.component_delta?.components ?? "",
            system.metrics_available === false ? "" : system.total_findings,
            system.status,
            system.comparison_comparable ? "Previous complete scan" : "Not comparable",
            system.metrics_available === false ? "" : system.severity_counts.critical,
            system.metrics_available === false ? "" : system.severity_counts.high,
            system.metrics_available === false ? "" : system.severity_counts.medium,
            system.metrics_available === false ? "" : system.severity_counts.low,
        ]),
    ];
}


function historyInSelectedPeriod(history) {
    const now = new Date();
    const start = new Date(now.getFullYear(), now.getMonth() - periodMonths() + 1, 1);
    return history.filter(scan => {
        const date = new Date(scan.scan_date);
        return !Number.isNaN(date.getTime()) && date >= start;
    });
}


function renderSystemHistory() {
    const select = document.getElementById("systemHistorySelect");
    if (!select) return;
    const system = summary.systems.find(item => item.id === select.value) || summary.systems[0];
    if (!system) return;
    select.value = system.id;

    const selected = historyInSelectedPeriod(system.history || []);
    const complete = selected.filter(scan =>
        !["partial", "failed", "cancelled", "unsupported", "unknown"].includes(String(scan.status || "").toLowerCase())
    );
    const dates = complete.map(scan => formatDate(scan.scan_date));
    const risk = document.getElementById("systemRiskHistory");
    const components = document.getElementById("systemComponentHistory");
    const note = document.getElementById("systemHistoryNote");

    risk.innerHTML = complete.length
        ? barChart(
            [{ name: "Risk score", color: "#b45309", values: complete.map(scan => Number(scan.risk_score || 0)) }],
            dates,
            { title: "System risk score history" }
        )
        : '<p class="muted">No complete scans in this period. Partial scans are excluded from comparison charts.</p>';

    const componentScans = complete.filter(scan =>
        scan.component_exposure?.available === true &&
        scan.component_exposure.components !== null &&
        scan.component_exposure.affected_components !== null
    );
    components.innerHTML = componentScans.length
        ? barChart(
            [
                { name: "Components", color: "#1665d8", values: componentScans.map(scan => Number(scan.component_exposure.components || 0)) },
                { name: "Affected components", color: "#b45309", values: componentScans.map(scan => Number(scan.component_exposure.affected_components || 0)) },
            ],
            componentScans.map(scan => formatDate(scan.scan_date)),
            { title: "System component exposure history" }
        )
        : '<p class="muted">Component inventory is unavailable for complete scans in this period.</p>';

    const latest = complete[complete.length - 1];
    const scoreDelta = latest?.risk_score_delta;
    const deltaText = scoreDelta === null || scoreDelta === undefined
        ? "No previous complete scan is available as a score baseline."
        : `Latest risk-score change versus the previous complete scan: ${scoreDelta > 0 ? "+" : ""}${scoreDelta}.`;
    note.textContent = `${periodLabel()}. Showing ${complete.length} complete scan${complete.length === 1 ? "" : "s"} for ${system.name}; incomplete scans are excluded from these comparison charts. ${deltaText} Available retained history starts ${formatDate(system.history_start)}.`;
}


function systemHistorySection() {
    const options = summary.systems.map(system =>
        `<option value="${escapeHtml(system.id)}">${escapeHtml(system.name)}</option>`
    ).join("");
    return `
        <section class="card">
            <div class="card__head">
                <h2>System history comparison</h2>
                <label class="toolbar" for="systemHistorySelect">
                    <span class="muted">System</span>
                    <select id="systemHistorySelect">${options}</select>
                </label>
            </div>
            <div class="grid-two">
                <div>
                    <p class="card__title">Risk score over time</p>
                    <div id="systemRiskHistory"></div>
                </div>
                <div>
                    <p class="card__title">Component exposure over time</p>
                    <div id="systemComponentHistory"></div>
                </div>
            </div>
            <p class="card__subtitle" id="systemHistoryNote"></p>
        </section>
    `;
}


function render() {
    const totals = summary.totals;

    view.innerHTML = `
        ${securityHeading()}
        <section class="card">

            <div class="card__head">
                <h2>Findings trend</h2>
                <span class="muted" id="trendPeriod">${escapeHtml(periodLabel())}</span>
            </div>

            <div class="grid-two">

                <div>
                    <p class="card__title">
                        Are you keeping pace with security findings?
                    </p>
                    <p class="card__subtitle">
                        New, persistent, regressed and resolved findings for every scan
                        recorded in the month.
                    </p>
                    <div id="trendChart">${trendChart(summary.trend)}</div>
                    <p class="card__subtitle" id="coverageSummary">${coverageSummary(summary.trend)}</p>
                </div>

                <div>
                    <p class="card__title">
                        Where does the risk sit today?
                    </p>
                    <p class="card__subtitle">
                        Open findings across the portfolio by severity.
                    </p>
                    ${severityChart(totals.severity_counts)}
                </div>

            </div>

        </section>

        ${systemHistorySection()}

        <section class="card">

            ${systemsCardHeader(csvExportButton())}

            <div class="table-wrap">
                <table class="data">
                    <thead>
                        <tr>
                            <th>System</th>
                            <th>Scan date</th>
                            <th>Rating</th>
                            <th>Risk score</th>
                            <th>Components</th>
                            <th>Findings</th>
                            <th>Coverage</th>
                            <th>Critical risk</th>
                            <th>High risk</th>
                            <th>Medium risk</th>
                            <th>Low risk</th>
                        </tr>
                    </thead>
                    <tbody id="systemRows"></tbody>
                </table>
            </div>

        </section>
    `;

    const rows = document.getElementById("systemRows");
    const search = document.getElementById("systemSearch");

    const paint = () => {
        const term = search.value.trim().toLowerCase();

        const matching = summary.systems.filter(
            system => !term ||
                String(system.name).toLowerCase().includes(term)
        );

        rows.innerHTML = matching.length
            ? matching.map(systemRow).join("")
            : `
                <tr>
                    <td colspan="11" class="empty">
                        No system matches this search.
                    </td>
                </tr>
            `;
    };

    search.addEventListener("input", paint);
    document.getElementById("systemHistorySelect").addEventListener("change", renderSystemHistory);
    renderSystemHistory();

    document
        .getElementById("exportCsv")
        .addEventListener("click", () =>
            downloadCsv("secguard-portfolio.csv", exportRows())
        );

    paint();
}


window.addEventListener("periodchange", () => {
    const chart = document.getElementById("trendChart");

    if (summary && chart) {
        chart.innerHTML = trendChart(summary.trend);
        document.getElementById("trendPeriod").textContent = periodLabel();
        document.getElementById("coverageSummary").textContent = coverageSummary(summary.trend);
        renderSystemHistory();
    }
});


async function load() {
    view.innerHTML = '<div class="card empty">Loading portfolio…</div>';

    try {
        summary = await getJson("/api/portfolio/summary");

        if (!summary.systems.length) {
            view.innerHTML = emptySecurity();

            return;
        }

        render();
    } catch (error) {
        renderLoadError(view, error, "Could not load portfolio.");
    }
}


load();
