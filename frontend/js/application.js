/*
|--------------------------------------------------------------------------
| System overview
|--------------------------------------------------------------------------
*/

const applicationId = currentApplicationId();

rememberApplication(applicationId);

const view = renderShell({
    scope: "system",
    active: "overview",
    applicationId,
    period: false,
    breadcrumbs: [
        { text: "Portfolio", href: "/dashboard.html" },
        { text: "Summary" },
    ],
});


function metric(label, value) {
    return `
        <div>
            <div class="kpi__value">${escapeHtml(value)}</div>
            <div class="kpi__label">${escapeHtml(label)}</div>
        </div>
    `;
}


function technologyList(technologies) {
    if (!technologies.length) {
        return '<p class="muted">No technology confidently detected.</p>';
    }

    return technologies
        .map(
            technology => `
                <div>
                    <strong>${escapeHtml(technology.name)}</strong>
                    <span class="muted">
                        · ${escapeHtml(technology.category)}
                        · ${escapeHtml(technology.confidence)}
                    </span>
                </div>
            `
        )
        .join("");
}


function historyRows(system) {
    if (!system || system.history.length < 2) {
        return `
            <tr>
                <td colspan="3" class="empty">
                    Only one scan recorded for this system.
                </td>
            </tr>
        `;
    }

    return [...system.history]
        .reverse()
        .map(
            entry => `
                <tr>
                    <td data-label="Scan">
                        <a href="/system-security.html?application=${
                            encodeURIComponent(entry.id)
                        }">${escapeHtml(formatDateTime(entry.scan_date))}</a>
                    </td>
                    <td data-label="Risk score">
                        ${escapeHtml(entry.risk_score)}
                    </td>
                    <td data-label="Findings">
                        ${escapeHtml(entry.total_findings)}
                    </td>
                </tr>
            `
        )
        .join("");
}


/*
|--------------------------------------------------------------------------
| Summary: rating, history and the findings to fix first
|--------------------------------------------------------------------------
*/

const ACTION_COUNT = 5;


function systemRatingHistory(system) {
    return system
        ? system.history.map(scan => ({
            at: scan.scan_date,
            rating: ratingFromScore(scan.risk_score),
        }))
        : [];
}


function summaryRatingCard(system, security) {
    const rating = system ? system.rating : ratingFromScore(security.risk_score);
    const deltas = system ? Object.values(system.severity_deltas || {}).reduce((sum, value) => sum + value, 0) : 0;

    return `
        <section class="card span-5">
            <p class="card__title">Security rating</p>
            <div class="kpi"><div>
                ${ratingMarkup(rating)}
                <div class="kpi__label">
                    Risk score ${escapeHtml(security.risk_score ?? 0)}/100 · grade ${escapeHtml(security.risk_grade || "-")}
                </div>
                ${system ? deltaMarkup(deltas) : ""}
            </div></div>
        </section>
    `;
}


function summarySeverityCard(findings, system) {
    const counts = countBySeverity(findings);

    return `
        <section class="card span-7">
            <p class="card__title">Open findings</p>
            ${severityBar(counts)}
            ${severityLegend(counts, (system || {}).severity_deltas || {})}
        </section>
    `;
}


function actionRow(finding) {
    const link = `/finding-detail.html?application=${encodeURIComponent(applicationId)}&finding=${encodeURIComponent(finding.id || "")}`;

    return `
        <a class="attention__item" href="${link}">
            <span class="row-title">${escapeHtml(finding.title)}</span>
            <span class="row-meta">
                ${escapeHtml(titleCase(finding.severity))} · ${escapeHtml(finding.location || "no location")} · ${escapeHtml(findingAge(finding.detected_at))}
            </span>
        </a>
    `;
}


function fixFirstCard(findings) {
    const first = sortFindings(findings).slice(0, ACTION_COUNT);

    return `
        <section class="card">
            <div class="card__head">
                <h2>Fix first</h2>
                <a class="chip" href="/findings.html?application=${encodeURIComponent(applicationId)}">All findings</a>
            </div>
            <p class="card__subtitle">The most severe open findings of the latest scan.</p>
            ${first.length ? first.map(actionRow).join("") : '<p class="muted">No open findings.</p>'}
        </section>
    `;
}


function objectiveRow(result) {
    const state = result.met === null
        ? '<span class="muted">Not measured</span>'
        : result.met
            ? '<span class="pill pill--met">Met</span>'
            : '<span class="pill pill--missed">Missed</span>';

    return `
        <div class="attention__item">
            <span class="row-title">${escapeHtml(result.label)} ${escapeHtml(result.target)}</span>
            <span class="row-meta">Now ${escapeHtml(result.actual ?? "-")} · ${state}</span>
        </div>
    `;
}


/* The portfolio objectives this system is measured against; hidden when none are set. */
function objectivesCard(system) {
    const results = system && system.objectives ? system.objectives.results : [];

    if (!results.length) {
        return "";
    }

    return `
        <section class="card">
            <div class="card__head"><h2>Objectives</h2><a class="chip" href="/applications.html">Edit objectives</a></div>
            <p class="card__subtitle">Targets every system in the portfolio is measured against.</p>
            ${results.map(objectiveRow).join("")}
        </section>
    `;
}


function summaryTop(application, findings, system, objectiveRecords) {
    const security = application.security || {};

    return `
        <div class="kpi-grid">
            ${summaryRatingCard(system, security)}
            ${summarySeverityCard(findings, system)}
        </div>

        <div class="grid-two grid-two--wide">
            <section class="card">
                <div class="card__head"><h2>Rating history</h2></div>
                ${ratingChart(systemRatingHistory(system))}
            </section>
            ${fixFirstCard(findings)}
        </div>

        ${objectivesCard(system)}
        ${governedObjectivesCard(objectiveRecords, application.id)}
    `;
}


function governedObjectivesCard(data, applicationId) {
    const records = (data?.records || []).filter(record =>
        record.status === "active" &&
        (record.scope === "portfolio" || (record.scope === "system" && record.application_id === applicationId))
    );
    if (!records.length) return "";
    return `
        <section class="card">
            <div class="card__head"><h2>Governed objectives</h2></div>
            <div class="table-wrap"><table class="data">
                <thead><tr><th>Objective</th><th>Target</th><th>Actual</th><th>Owner</th><th>Due date</th><th>Status</th></tr></thead>
                <tbody>${records.map(record => {
                    const progress = record.progress || {};
                    const status = String(progress.status || "unmeasured");
                    const scanHistory = (progress.history || []).map(point => `
                        <li>${escapeHtml(formatDateTime(point.scan_updated_at))} ·
                            ${escapeHtml(titleCase(point.status || "unmeasured"))} ·
                            ${escapeHtml(point.actual === null || point.actual === undefined ? "No metric" : String(point.actual))}
                        </li>
                    `).join("");

                    const variant = status === "met" ? "pill--met"
                        : ["missed", "overdue", "stale"].includes(status) ? "pill--missed" : "";
                    return `
                        <tr>
                            <td><strong>${escapeHtml(record.name)}</strong><div class="row-meta">${escapeHtml(record.scope === "portfolio" ? "Portfolio objective" : "System objective")}</div></td>
                            <td>${escapeHtml(String(record.target))}</td>
                            <td>${progress.actual === null || progress.actual === undefined ? "Unavailable" : escapeHtml(String(progress.actual))}</td>
                            <td>${escapeHtml(record.owner || "Unassigned")}</td>
                            <td>${escapeHtml(record.due_date || "—")}</td>
                            <td><span class="pill ${variant}">${escapeHtml(titleCase(status))}</span><div class="row-meta">${escapeHtml(progress.scan_id ? `Source scan ${progress.scan_id} · ${formatDateTime(progress.scan_updated_at)}` : "No source scan recorded")}</div><div class="row-meta">${escapeHtml(progress.reason || (progress.freshness === "fresh" ? "Fresh scan evidence" : "Scan evidence unavailable"))}</div><details><summary>Scan history (${(progress.history || []).length})</summary><ol>${scanHistory || "<li>No historical scan data.</li>"}</ol></details></td>
                        </tr>
                    `;
                }).join("")}</tbody>
            </table></div>
            <p class="card__subtitle">Objective evidence must come from a complete scan no older than ${Number(data.measurement_window_days || 30)} days.</p>
        </section>
    `;
}


function render(application, statistics, system, findings, objectiveRecords) {
    const surface = application.attack_surface || {};

    const security = application.security || {};

    const partial = application.status === "certificate_rejected";

    view.innerHTML = `
        ${pageHeading("SYSTEM / SUMMARY", application.name || "System summary", "Review the latest scan and system details.")}
        ${partial
            ? `<div class="notice notice--warning">
                    Only the TLS findings were recorded: the certificate of
                    ${escapeHtml(application.final_url)} was rejected, so no
                    HTTP response was ever observed.
                </div>`
            : ""}

        ${summaryTop(application, findings, system, objectiveRecords)}

        <section class="card">

            <div class="card__head">
                <h2>${escapeHtml(application.name)}</h2>
                <div class="toolbar">
                    <span class="pill">
                        ${escapeHtml(platformLabel(application.platform))}
                    </span>
                    <a
                        class="chip"
                        href="/system-security.html?application=${
                            encodeURIComponent(application.id)
                        }"
                    >Security</a>
                    <button
                        class="button button--danger"
                        id="deleteSystem"
                        type="button"
                    >Delete system</button>
                </div>
            </div>

            <dl class="pairs">
                <dt>Requested URL</dt>
                <dd class="mono">
                    ${escapeHtml(application.requested_url)}
                </dd>

                <dt>Final URL</dt>
                <dd class="mono">${escapeHtml(application.final_url)}</dd>

                <dt>Status</dt>
                <dd>${escapeHtml(application.status)}</dd>

                <dt>First scan</dt>
                <dd>${escapeHtml(formatDateTime(application.created_at))}</dd>

                <dt>Last update</dt>
                <dd>${escapeHtml(formatDateTime(application.updated_at))}</dd>
            </dl>

        </section>

        <section class="card">
            <div class="card__head"><h2>Scan result</h2></div>
            <div class="kpi">
                ${metric(
                    "HTTP status",
                    application.status_code ?? "-"
                )}
                ${metric(
                    "Response time",
                    application.response_time_ms != null
                        ? `${application.response_time_ms} ms`
                        : "-"
                )}
                ${metric("Findings", security.total_findings ?? 0)}
                ${metric("Rules evaluated", security.rules_evaluated ?? 0)}
                ${metric("Risk score", security.risk_score ?? 0)}
                ${metric("Grade", security.risk_grade || "-")}
            </div>
        </section>

        <div class="grid-two">

            <section class="card">
                <div class="card__head"><h2>Attack surface</h2></div>
                <div class="kpi">
                    ${metric("Pages", (surface.pages || []).length)}
                    ${metric("Forms", (surface.forms || []).length)}
                    ${metric("Scripts", (surface.scripts || []).length)}
                    ${metric("Endpoints", (surface.endpoints || []).length)}
                </div>
                <p style="margin-bottom:0">
                    <a href="/attack-surface.html?application=${
                        encodeURIComponent(application.id)
                    }">Inspect the attack surface</a>
                </p>
            </section>

            <section class="card">
                <div class="card__head"><h2>Technologies</h2></div>
                ${technologyList(application.technologies || [])}
            </section>

        </div>

        ${Object.keys(statistics || {}).length
            ? `<section class="card">
                    <div class="card__head"><h2>Model statistics</h2></div>
                    <div class="kpi">
                        ${Object.entries(statistics)
                            .map(([name, value]) =>
                                metric(titleCase(name.replace(/_/g, " ")),
                                    value)
                            )
                            .join("")}
                    </div>
                </section>`
            : ""}

        <section class="card">
            <div class="card__head"><h2>Scan history</h2></div>
            <div class="table-wrap">
                <table class="data">
                    <thead>
                        <tr>
                            <th>Scan</th>
                            <th>Risk score</th>
                            <th>Findings</th>
                        </tr>
                    </thead>
                    <tbody>${historyRows(system)}</tbody>
                </table>
            </div>
        </section>
    `;

    document
        .getElementById("deleteSystem")
        .addEventListener("click", async event => {
            const scans = system ? system.scan_count : 1;

            const confirmation =
                scans > 1
                    ? `Delete this system and all ${scans} of its scans?`
                    : "Delete this system and its findings?";

            if (!window.confirm(confirmation)) {
                return;
            }

            event.target.disabled = true;

            try {
                await deleteSystem(system || { id: application.id });

                removeStoredValue("currentApplicationId");

                window.location.href = "/dashboard.html";
            } catch (error) {
                event.target.disabled = false;

                window.alert(error.message || "Delete failed.");
            }
        });
}


async function load() {
    if (!applicationId) {
        renderNoApplicationSelected(view);

        return;
    }

    view.innerHTML = '<div class="card empty">Loading system…</div>';

    try {
        const [details, summary, findingsPayload, objectiveRecords] = await Promise.all([
            getJson(
                `/api/applications/${encodeURIComponent(applicationId)}`
            ),
            getJson("/api/portfolio/summary"),
            getJson(
                `/api/applications/${encodeURIComponent(applicationId)}/findings`
            ),
            getJson("/api/objective-records").catch(() => ({ records: [], measurement_window_days: 30 })),
        ]);

        render(
            details.application,
            details.model_statistics,
            summary.systems.find(system =>
                system.history.some(entry => entry.id === applicationId)
            ),
            findingsPayload.findings || [],
            objectiveRecords
        );
    } catch (error) {
        renderLoadError(view, error, "Could not load the system.");
    }
}


load();
