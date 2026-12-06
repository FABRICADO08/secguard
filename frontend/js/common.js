/*
|--------------------------------------------------------------------------
| Shared helpers
|--------------------------------------------------------------------------
*/

const SEVERITY_ORDER = [
    "critical",
    "high",
    "medium",
    "low",
    "informational",
];

const SEVERITY_INITIAL = {
    critical: "C",
    high: "H",
    medium: "M",
    low: "L",
    informational: "I",
};

/*
 * The generic and platform rule catalogues tag findings with the 2021
 * OWASP Top 10, so the whole list is shown and categories without a
 * finding are reported as clean rather than omitted.
 */
const OWASP_TOP_TEN = [
    "A01:2021 Broken Access Control",
    "A02:2021 Cryptographic Failures",
    "A03:2021 Injection",
    "A04:2021 Insecure Design",
    "A05:2021 Security Misconfiguration",
    "A06:2021 Vulnerable and Outdated Components",
    "A07:2021 Identification and Authentication Failures",
    "A08:2021 Software and Data Integrity Failures",
    "A09:2021 Security Logging and Monitoring Failures",
    "A10:2021 Server-Side Request Forgery",
];

const UNCLASSIFIED = "Unclassified";


function escapeHtml(value) {
    return String(value ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}


function titleCase(value) {
    const text = String(value || "");

    return text.charAt(0).toUpperCase() + text.slice(1);
}


function queryParameter(name) {
    return new URLSearchParams(window.location.search).get(name);
}


/*
 * Browser storage can be blocked (private windows, strict settings) and then
 * throws on access; a page must keep working without it.
 */
function storedValue(key) {
    try {
        return localStorage.getItem(key) || "";
    } catch {
        return "";
    }
}


/* Returns whether the value was kept, so a caller can say so when it was not. */
function storeValue(key, value) {
    try {
        localStorage.setItem(key, value);
        return true;
    } catch {
        return false;
    }
}


function removeStoredValue(key) {
    try {
        localStorage.removeItem(key);
    } catch {
        // Nothing stored, nothing to remove.
    }
}


function currentApplicationId() {
    return queryParameter("application") || storedValue("currentApplicationId");
}

function renderNoApplicationSelected(view) {
    view.innerHTML = `
        <div class="notice notice--warning">
            No application selected.
            <a href="/dashboard.html">Pick one from the portfolio</a>.
        </div>
    `;
}


function rememberApplication(applicationId) {
    if (applicationId) {
        storeValue("currentApplicationId", applicationId);
    }
}


function systemsCardHeader(actionMarkup) {
    return `
        <div class="card__head">
            <h2>Systems</h2>
            <div class="toolbar">
                <input
                    type="search"
                    id="systemSearch"
                    placeholder="Search by system name"
                    aria-label="Search by system name"
                >
                ${actionMarkup}
            </div>
        </div>
    `;
}


function portfolioEmptyState() {
    return `
        <section class="card empty">
            <p>No system has been analyzed yet.</p>
            <p><a class="button" href="/index.html">
                Run the first scan
            </a></p>
        </section>
    `;
}


function csvExportButton() {
    return '<button class="chip" id="exportCsv" type="button">Export as CSV</button>';
}


function navigateWithParameters(parameters, applicationId) {
    parameters.set("application", applicationId);
    window.location.search = parameters.toString();
}


function wireCsvExport(buttonId, filename, rows) {
    document
        .getElementById(buttonId)
        .addEventListener("click", () => downloadCsv(filename, rows()));
}


const FINDING_CSV_COLUMNS = {
    rule: ["Rule", finding => finding.rule_id],
    title: ["Title", finding => finding.title],
    severity: ["Severity", finding => finding.severity],
    risk: ["Risk", finding => (finding.risk || {}).score],
    category: ["Category", finding => finding.category],
    owasp: ["OWASP", finding => finding.owasp],
    cwe: ["CWE", finding => finding.cwe],
    location: ["Location", finding => finding.location],
    confidence: ["Confidence", finding => finding.confidence],
    platform: ["Platform", finding => platformLabel(finding.platform)],
    detectedAt: ["Detected at", finding => finding.detected_at],
};


function findingsCsvRows(findings, columnNames) {
    const columns = columnNames.map(name => FINDING_CSV_COLUMNS[name]);
    return [
        columns.map(([header]) => header),
        ...findings.map(finding =>
            columns.map(([, value]) => value(finding))
        ),
    ];
}


function renderLoadError(view, error, fallback) {
    view.innerHTML = `
        <div class="notice notice--error">
            ${escapeHtml(error.message || fallback)}
        </div>
    `;
}


function requireApplication(view, applicationId) {
    if (applicationId) {
        return true;
    }

    view.innerHTML = `
        <div class="notice notice--warning">
            No application selected.
            <a href="/dashboard.html">Pick one from the portfolio</a>.
        </div>
    `;
    return false;
}


function showLoading(view, label) {
    view.innerHTML = `<div class="card empty">Loading ${escapeHtml(label)}…</div>`;
}


const API_TOKEN_KEY = "secguardApiToken";


function apiToken() {
    return storedValue(API_TOKEN_KEY);
}


/*
 * The scanning and delete endpoints require the token configured with
 * SECGUARD_API_TOKEN whenever the server was started with one.
 */
async function apiFetch(url, options) {
    const settings = { ...(options || {}) };

    const token = apiToken();

    if (token) {
        settings.headers = {
            ...(settings.headers || {}),
            "X-API-Key": token,
        };
    }

    return fetch(url, settings);
}


/* An error page from a proxy is HTML, not JSON; never let that surface as a parse error. */
async function readJson(response) {
    try {
        return await response.json();
    } catch {
        return {};
    }
}


function failureMessage(response, data, fallback) {
    if (data.error) {
        return data.error;
    }

    if (response.status === 401) {
        return "Your session has expired. Sign in again.";
    }

    if (response.status === 403) {
        return "You do not have access to this.";
    }

    return response.status >= 500
        ? "The server had a problem. Try again in a moment."
        : fallback;
}


/*
 * Run a request on behalf of a button: the button stays disabled while it is in
 * flight (no double submits) and a network failure becomes a message, not an
 * unhandled rejection. Returns null when the request failed.
 */
async function runGuarded(button, message, task) {
    if (button) {
        button.disabled = true;
    }

    try {
        return await task();
    } catch {
        message.className = "notice notice--error";
        message.textContent = "The request failed. Check your connection and try again.";
        return null;
    } finally {
        if (button) {
            button.disabled = false;
        }
    }
}


async function getJson(url) {
    const response = await apiFetch(url);

    const data = await readJson(response);

    if (!response.ok) {
        throw new Error(failureMessage(response, data, "Request failed."));
    }

    return data;
}


/* ----------------------------------------------------------- formatting */

function formatDate(value) {
    if (!value) {
        return "-";
    }

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return String(value);
    }

    return date.toLocaleDateString("en-US", {
        month: "short",
        day: "numeric",
        year: "numeric",
    });
}


function formatDateTime(value) {
    if (!value) {
        return "-";
    }

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return String(value);
    }

    return `${formatDate(value)}, ${date.toLocaleTimeString("en-US", {
        hour: "numeric",
        minute: "2-digit",
    })}`;
}


function findingAge(value) {
    if (!value) {
        return "-";
    }

    const detected = new Date(value);

    if (Number.isNaN(detected.getTime())) {
        return "-";
    }

    const days = Math.max(
        0,
        Math.floor((Date.now() - detected.getTime()) / 86400000)
    );

    if (days < 31) {
        return `${days} D`;
    }

    if (days < 365) {
        return `${Math.floor(days / 30)} M`;
    }

    return `${Math.floor(days / 365)} Y`;
}


function monthLabel(month) {
    const [year, index] = String(month).split("-");

    const date = new Date(Number(year), Number(index) - 1, 1);

    return date.toLocaleDateString("en-US", { month: "short" });
}


/* ----------------------------------------------------------- components */

function ratingMarkup(rating) {
    const value = Number(rating || 0);

    const width = Math.max(0, Math.min(100, (value / 5) * 100));

    return `
        <span class="rating">
            <span
                class="rating__stars"
                role="img"
                aria-label="${value.toFixed(1)} out of 5 stars"
            >
                ★★★★★
                <span style="width:${width}%">★★★★★</span>
            </span>
            <span class="rating__value">(${value.toFixed(1)})</span>
        </span>
    `;
}


/* Mirrors backend/portfolio/summary.py so a rating never disagrees. */
function ratingFromScore(score) {
    const value = Math.min(Math.max(Number(score) || 0, 0), 100);

    return Math.round((5 - (value / 100) * 4.5) * 10) / 10;
}


function severityBar(counts) {
    const values = SEVERITY_ORDER.map(severity => ({
        severity,
        count: Number((counts || {})[severity] || 0),
    }));

    const total = values.reduce((sum, item) => sum + item.count, 0);

    if (!total) {
        return '<div class="severity-bar"></div>';
    }

    return `
        <div class="severity-bar">
            ${values
                .filter(item => item.count)
                .map(
                    item => `
                        <i
                            class="sev-${item.severity}"
                            style="width:${(item.count / total) * 100}%"
                            title="${item.count} ${item.severity}"
                        ></i>
                    `
                )
                .join("")}
        </div>
    `;
}


function deltaMarkup(value) {
    const delta = Number(value || 0);

    if (!delta) {
        return '<span class="kpi__delta delta-flat" title="No change since the previous scan">= 0</span>';
    }

    const direction = delta > 0 ? "delta-up" : "delta-down";

    return `
        <span class="kpi__delta ${direction}" title="Change since the previous scan">
            ${delta > 0 ? "+" : ""}${delta}
        </span>
    `;
}


function severityLegend(counts, deltas) {
    return `
        <div class="severity-legend">
            ${["critical", "high", "medium", "low"]
                .map(
                    severity => `
                        <div class="border-${severity}">
                            <div class="count">
                                ${Number((counts || {})[severity] || 0)}
                            </div>
                            ${deltas
                                ? deltaMarkup((deltas || {})[severity])
                                : ""}
                            <div class="name">${titleCase(severity)}</div>
                        </div>
                    `
                )
                .join("")}
        </div>
    `;
}


function severityChips(counts) {
    const chips = SEVERITY_ORDER.filter(
        severity => Number((counts || {})[severity] || 0) > 0
    ).map(
        severity => `
            <span class="chip-count ${severity}" title="${severity}">
                ${SEVERITY_INITIAL[severity]}
                ${Number(counts[severity])}
            </span>
        `
    );

    return chips.length
        ? chips.join(" ")
        : '<span class="muted">No findings</span>';
}


/*
 * Findings carry a 0-100 risk score; the tables show it on the familiar
 * 0-10 scale next to the severity initial.
 */
function riskChip(finding) {
    const severity = String(finding.severity || "informational");

    const score = Number((finding.risk || {}).score || 0) / 10;

    return `
        <span class="cvss sev-${severity}">
            ${score.toFixed(1)}
            ${SEVERITY_INITIAL[severity] || "I"}
        </span>
    `;
}


function severityRank(severity) {
    const index = SEVERITY_ORDER.indexOf(
        String(severity || "informational").toLowerCase()
    );

    return index === -1 ? SEVERITY_ORDER.length : index;
}


function sortFindings(findings) {
    return [...findings].sort(
        (left, right) =>
            severityRank(left.severity) - severityRank(right.severity) ||
            String(left.title || "").localeCompare(String(right.title || ""))
    );
}


function countBySeverity(findings) {
    const counts = {};

    SEVERITY_ORDER.forEach(severity => {
        counts[severity] = 0;
    });

    findings.forEach(finding => {
        const severity = String(
            finding.severity || "informational"
        ).toLowerCase();

        counts[severity] = (counts[severity] || 0) + 1;
    });

    return counts;
}


/* ------------------------------------------------------------- grouping */

const GROUPINGS = {
    owasp: {
        label: "OWASP Top 10 (2021)",
        of: finding => String(finding.owasp || "").trim() || UNCLASSIFIED,
        all: () => [...OWASP_TOP_TEN, UNCLASSIFIED],
    },
    category: {
        label: "Category",
        of: finding => titleCase(finding.category || UNCLASSIFIED),
        all: () => [],
    },
    severity: {
        label: "Severity",
        of: finding => titleCase(finding.severity || "informational"),
        all: () => SEVERITY_ORDER.map(titleCase),
    },
    platform: {
        label: "Platform",
        of: finding => platformLabel(finding.platform),
        all: () => [],
    },
};


function groupFindings(findings, grouping) {
    const definition = Object.hasOwn(GROUPINGS, grouping) ? GROUPINGS[grouping] : GROUPINGS.owasp;

    const groups = new Map();

    definition.all().forEach(name => groups.set(name, []));

    findings.forEach(finding => {
        const name = definition.of(finding);

        if (!groups.has(name)) {
            groups.set(name, []);
        }

        groups.get(name).push(finding);
    });

    return [...groups.entries()].map(([name, items]) => ({
        name,
        findings: sortFindings(items),
        counts: countBySeverity(items),
    }));
}


/* ------------------------------------------------------------ CSV export */

/*
 * Text starting with = + - @ (or a tab/CR) runs as a formula when the file is
 * opened in Excel, and finding titles and locations come from scanned data.
 * A leading apostrophe makes the spreadsheet treat it as plain text.
 */
function csvCell(cell) {
    const text = String(cell ?? "");
    const guarded = typeof cell !== "number" && /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;

    return `"${guarded.replaceAll('"', '""')}"`;
}


function toCsv(rows) {
    return rows.map(row => row.map(csvCell).join(",")).join("\r\n");
}


function downloadCsv(filename, rows) {
    const blob = new Blob([toCsv(rows)], {
        type: "text/csv;charset=utf-8",
    });

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;
    link.download = filename;

    document.body.appendChild(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);
}


/* ---------------------------------------------------------------- charts */

/**
 * Grouped bar chart drawn as inline SVG so the product needs no
 * charting dependency and still scales with its container.
 */
function barChart(series, categories, options) {
    const settings = options || {};

    const width = 640;
    const height = 220;
    const padding = { top: 16, right: 8, bottom: 34, left: 30 };

    const plotWidth = width - padding.left - padding.right;
    const plotHeight = height - padding.top - padding.bottom;

    const maximum = Math.max(
        1,
        ...series.flatMap(entry => entry.values)
    );

    const slot = plotWidth / Math.max(1, categories.length);
    const barWidth = Math.max(
        2,
        (slot * 0.7) / Math.max(1, series.length)
    );

    const ticks = [0, 0.25, 0.5, 0.75, 1].map(fraction =>
        Math.round(maximum * fraction)
    );

    const gridlines = ticks
        .map(tick => {
            const y =
                padding.top + plotHeight - (tick / maximum) * plotHeight;

            return `
                <line
                    x1="${padding.left}" y1="${y}"
                    x2="${width - padding.right}" y2="${y}"
                    stroke="#e3e8ef"
                />
                <text x="${padding.left - 6}" y="${y + 3}" text-anchor="end">
                    ${tick}
                </text>
            `;
        })
        .join("");

    const bars = categories
        .map((category, index) => {
            const base = padding.left + slot * index + slot * 0.15;

            return series
                .map((entry, position) => {
                    const value = Number(entry.values[index] || 0);

                    const barHeight = (value / maximum) * plotHeight;

                    const x = base + position * barWidth;
                    const y = padding.top + plotHeight - barHeight;

                    return `
                        <rect
                            x="${x}" y="${y}"
                            width="${barWidth - 1}"
                            height="${Math.max(0, barHeight)}"
                            fill="${entry.color}"
                        >
                            <title>${escapeHtml(category)} –
                                ${escapeHtml(entry.name)}: ${value}</title>
                        </rect>
                        ${value
                            ? `<text
                                    x="${x + barWidth / 2}"
                                    y="${y - 4}"
                                    text-anchor="middle"
                                >${value}</text>`
                            : ""}
                    `;
                })
                .join("");
        })
        .join("");

    const labels = categories
        .map((category, index) => {
            const x = padding.left + slot * index + slot / 2;

            return `
                <text
                    x="${x}"
                    y="${height - 12}"
                    text-anchor="middle"
                >${escapeHtml(category)}</text>
            `;
        })
        .join("");

    return `
        <svg
            class="chart"
            viewBox="0 0 ${width} ${height}"
            preserveAspectRatio="xMidYMid meet"
            role="img"
            aria-label="${escapeHtml(settings.title || "Chart")}"
        >
            ${gridlines}
            ${bars}
            ${labels}
        </svg>

        <div class="chart-legend">
            ${series
                .map(
                    entry => `
                        <span>
                            <i style="background:${entry.color}"></i>
                            ${escapeHtml(entry.name)}
                        </span>
                    `
                )
                .join("")}
        </div>
    `;
}

/*
|--------------------------------------------------------------------------
| System deletion
|--------------------------------------------------------------------------
| A system is the whole lineage of scans of one target, so deleting it
| has to remove every scan record: dropping only the latest one would
| promote its predecessor and leave the system on the portfolio.
|
| Every scan is attempted even when one of them fails, and a scan that
| is already gone counts as deleted, so retrying a partial deletion
| resumes instead of stopping on the first record it removed.
*/

async function deleteSystem(system) {
    const identifiers = (system.history || [])
        .map(scan => scan.id)
        .filter(Boolean);

    if (!identifiers.includes(system.id)) {
        identifiers.push(system.id);
    }

    let failure = "";

    for (const identifier of identifiers) {
        const response = await apiFetch(
            `/api/applications/${encodeURIComponent(identifier)}`,
            { method: "DELETE" }
        );

        if (response.ok || response.status === 404) {
            continue;
        }

        const data = await response.json().catch(() => ({}));

        failure = data.error || "Delete failed.";
    }

    if (failure) {
        throw new Error(failure);
    }
}


/* ---------------------------------------------------- application health */

function systemName(fullName) {
    return String(fullName || "").split("/").pop();
}


function platformLabel(platform) {
    return platform === "Repository" ? "GitHub" : String(platform || "Generic");
}


function gradeBadge(grade, small) {
    const letter = /^[A-F]$/.test(String(grade || "")) ? grade : "";

    return `
        <span
            class="grade ${small ? "grade--small" : ""} grade-${letter || "none"}"
            title="${letter ? `Health grade ${letter}` : "Not scanned"}"
        >${letter || "–"}</span>
    `;
}


let currentUserRequest = null;


function currentUser() {
    if (!currentUserRequest) {
        currentUserRequest = getJson("/api/auth/me").catch(() => ({
            github_enabled: false,
            authenticated: false,
            user: null,
            unavailable: true,
        }));
    }

    return currentUserRequest;
}


function signInUrl() {
    return `/login.html?next=${encodeURIComponent(
        window.location.pathname + window.location.search
    )}`;
}


function userChipMarkup(me) {
    if (!me.github_enabled) {
        return "";
    }

    if (!me.authenticated) {
        return `<a class="button" href="${escapeHtml(signInUrl())}">Sign in with GitHub</a>`;
    }

    return `
        <span class="user-chip">
            ${me.user.avatar_url
                ? `<img src="${escapeHtml(me.user.avatar_url)}" alt="">`
                : ""}
            <span class="user-chip__identity">
                <span title="${escapeHtml(me.user.name || me.user.login)}">${escapeHtml(me.user.login)}</span>
                <small class="user-chip__role">GitHub account</small>
            </span>
            <button class="button button--ghost" id="signOut" type="button">
                Sign out
            </button>
        </span>
    `;
}


function bindSignOut() {
    const button = document.getElementById("signOut");

    if (button) {
        button.addEventListener("click", async () => {
            await apiFetch("/auth/logout", { method: "POST" });

            window.location.href = "/login.html";
        });
    }
}


async function renameApplication(fullName, label) {
    const [owner, name] = String(fullName).split("/");

    const response = await apiFetch(
        `/api/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/name`,
        {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name: label }),
        }
    );

    const data = await readJson(response);

    if (!response.ok) {
        throw new Error(failureMessage(response, data, "Could not rename the application."));
    }

    return data.name;
}


async function triggerRepositoryScan(fullName) {
    const [owner, name] = String(fullName).split("/");

    const response = await apiFetch(
        `/api/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/scan`,
        { method: "POST" }
    );

    const data = await readJson(response);

    if (!response.ok) {
        throw new Error(failureMessage(response, data, "Could not start the scan."));
    }

    return data;
}


const WORKFLOW_STATUSES = {
    open: "Open",
    in_progress: "In progress",
    false_positive: "False positive",
    accepted_risk: "Accepted risk",
};


function workflowChip(finding) {
    const workflow = finding.workflow || {};
    const label = WORKFLOW_STATUSES[workflow.status] || "Open";
    const overdue = workflow.overdue
        ? ' <span class="pill pill--overdue">Overdue</span>'
        : "";

    return `<span class="pill">${escapeHtml(label)}</span>${overdue}`;
}


/*
|--------------------------------------------------------------------------
| Rating history chart
|--------------------------------------------------------------------------
| points: [{ at, rating }] oldest first. Shared by the portfolio and system pages.
*/

const CHART = { width: 640, height: 200, left: 36, right: 10, top: 16, bottom: 20 };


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


function ratingChart(points) {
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
