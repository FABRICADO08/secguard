/*
|--------------------------------------------------------------------------
| Portfolio overview
|--------------------------------------------------------------------------
*/

const view = renderShell({
    scope: "portfolio",
    active: "overview",
    period: false,
    breadcrumbs: [{ text: "Portfolio" }],
    tools: `
        <a class="button button--ghost" href="/applications.html">Manage systems</a>
        <a class="button" href="/index.html">New scan</a>
    `,
});


/*
|--------------------------------------------------------------------------
| Rating history and "needs attention"
|--------------------------------------------------------------------------
*/

const TREND_POINTS = 12;
const CHART = { width: 640, height: 200, left: 36, right: 10, top: 16, bottom: 20 };
const FILTERS = [
    ["all", "All systems", () => true],
    ["attention", "Needs attention", system => acuteCount(system) > 0],
    ["clean", "No critical or high", system => acuteCount(system) === 0],
];

let filterKey = "all";


function acuteCount(system) {
    return system.severity_counts.critical + system.severity_counts.high;
}


/* Portfolio rating at every scan date: each system counts from its first scan on. */
function ratingHistory(systems) {
    const events = systems
        .flatMap(system => system.history.map(scan => ({
            at: scan.scan_date,
            system: system.id,
            rating: ratingFromScore(scan.risk_score),
        })))
        .sort((left, right) => String(left.at).localeCompare(String(right.at)));

    const latest = new Map();

    return events.map(event => {
        latest.set(event.system, event.rating);

        const ratings = [...latest.values()];

        return {
            at: event.at,
            rating: ratings.reduce((sum, value) => sum + value, 0) / ratings.length,
        };
    }).slice(-TREND_POINTS);
}


function chartX(index, count) {
    const span = CHART.width - CHART.left - CHART.right;

    return CHART.left + (count < 2 ? span : (index / (count - 1)) * span);
}


function chartY(rating) {
    const span = CHART.height - CHART.top - CHART.bottom;

    return CHART.top + (1 - (Math.min(Math.max(rating, 0), 5) - 0) / 5) * span;
}


function trendGrid() {
    return [1, 2, 3, 4, 5].map(level => `
        <line x1="${CHART.left}" x2="${CHART.width - CHART.right}"
            y1="${chartY(level)}" y2="${chartY(level)}" class="trend__grid"/>
        <text x="4" y="${chartY(level) + 4}" class="trend__label">${level}</text>
    `).join("");
}


function trendChart(points) {
    if (points.length < 2) {
        return '<p class="muted">The history appears after a system has been scanned twice.</p>';
    }

    const coordinates = points.map(
        (point, index) => `${chartX(index, points.length).toFixed(1)},${chartY(point.rating).toFixed(1)}`
    );
    const last = points[points.length - 1];
    const summary = `Portfolio security rating from ${points[0].rating.toFixed(1)} to ${last.rating.toFixed(1)} over ${points.length} scans.`;

    return `
        <svg viewBox="0 0 ${CHART.width} ${CHART.height}" class="trend" role="img"
            aria-label="${escapeHtml(summary)}">
            ${trendGrid()}
            <polyline points="${coordinates.join(" ")}" class="trend__line"/>
            <circle cx="${chartX(points.length - 1, points.length)}" cy="${chartY(last.rating)}" r="5"
                class="trend__end"/>
        </svg>
        <div class="trend__axis">
            <span>${escapeHtml(formatDate(points[0].at))}</span>
            <span>${escapeHtml(formatDate(last.at))}</span>
        </div>
    `;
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
                ${system.severity_counts.critical} critical, ${system.severity_counts.high} high · ${escapeHtml(change)}
            </span>
        </a>
    `;
}


function attentionCard(systems) {
    const worst = systems
        .filter(system => acuteCount(system) > 0)
        .sort((left, right) =>
            right.severity_counts.critical - left.severity_counts.critical ||
            acuteCount(right) - acuteCount(left))
        .slice(0, 4);

    return `
        <section class="card">
            <div class="card__head"><h2>Needs attention</h2></div>
            <p class="card__subtitle">Systems with the most critical and high findings.</p>
            ${worst.length
                ? worst.map(attentionItem).join("")
                : '<p class="muted">No system has a critical or high finding.</p>'}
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
    const link = `/system-security.html?application=${encodeURIComponent(
        system.id
    )}`;

    return `
        <tr class="row-${
            system.severity_counts.critical
                ? "critical"
                : system.severity_counts.high
                    ? "high"
                    : "low"
        }">

            <td data-label="System">
                <div>
                    <a class="row-title" href="${link}">
                        ${escapeHtml(system.name)}
                    </a>
                    <div class="row-meta mono">
                        ${escapeHtml(system.url || "")}
                    </div>
                </div>
            </td>

            <td data-label="Platform">
                <span class="pill">${escapeHtml(platformLabel(system.platform))}</span>
            </td>

            <td data-label="Last scan">
                ${escapeHtml(formatDate(system.scan_date))}
            </td>

            <td data-label="Security rating">
                ${ratingMarkup(system.rating)}
            </td>

            <td data-label="Findings">
                <strong>${system.total_findings}</strong>
                ${deltaMarkup(
                    Object.values(system.severity_deltas || {}).reduce(
                        (sum, value) => sum + value,
                        0
                    )
                )}
            </td>

            <td data-label="Severity">
                ${severityChips(system.severity_counts)}
            </td>

            <td data-label="Actions">
                <button
                    class="button button--danger"
                    data-delete="${escapeHtml(system.id)}"
                    type="button"
                >
                    Delete
                </button>
            </td>

        </tr>
    `;
}


function render(summary) {
    const totals = summary.totals;

    const acute =
        totals.severity_counts.critical + totals.severity_counts.high;

    view.innerHTML = `
        <div class="kpi-grid">

            <section class="card span-3">
                <p class="card__title">Systems</p>
                <div class="kpi">
                    <div>
                        <div class="kpi__value">${totals.systems}</div>
                        <div class="kpi__label">analyzed</div>
                    </div>
                </div>
            </section>

            <section class="card span-3">
                <p class="card__title">Findings</p>
                <div class="kpi">
                    <div>
                        <div class="kpi__value">${totals.findings}</div>
                        <div class="kpi__label">open</div>
                    </div>
                </div>
            </section>

            <section class="card span-3">
                <p class="card__title">Critical + High</p>
                <div class="kpi">
                    <div>
                        <div class="kpi__value">${acute}</div>
                        <div class="kpi__label">need attention</div>
                    </div>
                </div>
            </section>

            <section class="card span-3">
                <p class="card__title">Portfolio security rating</p>
                <div class="kpi">
                    <div>
                        ${ratingMarkup(totals.rating)}
                        <div class="kpi__label">average of all systems</div>
                    </div>
                </div>
            </section>

        </div>

        <div class="grid-two grid-two--wide">
            <section class="card">
                <div class="card__head"><h2>Portfolio security rating</h2></div>
                ${trendChart(ratingHistory(summary.systems))}
            </section>
            ${attentionCard(summary.systems)}
        </div>

        <section class="card">

            ${systemsCardHeader(
                `<div class="filter-chips" role="group" aria-label="Filter systems">${filterChips()}</div>
                 <a class="chip" href="/portfolio-security.html">Security view</a>
                 <a class="chip" href="/applications.html">Add system</a>`
            )}

            <div class="table-wrap">
                <table class="data">
                    <thead>
                        <tr>
                            <th>System</th>
                            <th>Platform</th>
                            <th>Last scan</th>
                            <th>Security rating</th>
                            <th>Findings</th>
                            <th>Severity</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody id="systemRows"></tbody>
                </table>
            </div>

            <div id="systemEmpty" class="empty hidden"></div>

        </section>
    `;

    const rows = document.getElementById("systemRows");
    const search = document.getElementById("systemSearch");

    const paint = () => {
        const term = search.value.trim().toLowerCase();

        const filter = FILTERS.find(entry => entry[0] === filterKey) || FILTERS[0];

        const matching = [...summary.systems]
            .sort((left, right) => left.rating - right.rating)
            .filter(system =>
                filter[2](system) &&
                (!term ||
                    String(system.name).toLowerCase().includes(term) ||
                    String(system.url || "").toLowerCase().includes(term)));

        rows.innerHTML = matching.length
            ? matching.map(systemRow).join("")
            : `
                <tr>
                    <td colspan="7" class="empty">
                        No system matches this search.
                    </td>
                </tr>
            `;
    };

    search.addEventListener("input", paint);

    view.querySelector(".filter-chips").addEventListener("click", event => {
        const chip = event.target.closest("[data-filter]");

        if (chip) {
            filterKey = chip.dataset.filter;
            view.querySelectorAll("[data-filter]").forEach(item => {
                item.classList.toggle("is-selected", item === chip);
                item.setAttribute("aria-pressed", String(item === chip));
            });
            paint();
        }
    });

    rows.addEventListener("click", async event => {
        const button = event.target.closest("[data-delete]");

        if (!button) {
            return;
        }

        const system = summary.systems.find(
            entry => entry.id === button.dataset.delete
        );

        if (!system) {
            return;
        }

        const confirmation =
            system.scan_count > 1
                ? `Delete this system and all ${system.scan_count} of its` +
                  " scans?"
                : "Delete this system and its findings?";

        if (!window.confirm(confirmation)) {
            return;
        }

        button.disabled = true;

        try {
            await deleteSystem(system);

            load();
        } catch (error) {
            button.disabled = false;

            window.alert(error.message || "Delete failed.");
        }
    });

    paint();
}


async function load() {
    view.innerHTML = '<div class="card empty">Loading portfolio…</div>';

    try {
        const summary = await getJson("/api/portfolio/summary");

        if (!summary.systems.length) {
            view.innerHTML = portfolioEmptyState();

            return;
        }

        render(summary);
    } catch (error) {
        renderLoadError(view, error, "Could not load portfolio.");
    }
}


load();
