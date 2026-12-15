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


function crawlCoverageCard(coverage) {
    if (!coverage || typeof coverage !== "object") return "";

    const status = String(coverage.status || "unknown");
    const failures = Array.isArray(coverage.page_failures) ? coverage.page_failures : [];
    const truncated = Array.isArray(coverage.truncated_links) ? coverage.truncated_links : [];
    const details = [
        ...failures.map(item => `<li>${escapeHtml(item.url || "Unknown page")} · ${escapeHtml(item.reason || "Request failed")}</li>`),
        ...truncated.slice(0, 20).map(url => `<li>${escapeHtml(url)} · Not crawled (page limit)</li>`),
    ];

    return `
        <section class="card" id="crawl-coverage">
            <div class="card__head">
                <h2>URL crawl coverage</h2>
                <span class="pill ${status === "completed" ? "pill--met" : "pill--missed"}">${escapeHtml(status)}</span>
            </div>
            <div class="kpi">
                ${metric("Pages scanned", `${Number(coverage.pages_scanned || 0)} / ${Number(coverage.page_limit || 0)}`)}
                ${metric("Pages attempted", Number(coverage.pages_attempted || 0))}
                ${metric("Queued pages not scanned", Number(coverage.queued_pages_not_scanned || 0))}
                ${metric("Discovered links omitted", Number(coverage.discovered_links_not_queued || 0))}
            </div>
            ${details.length
                ? `<p class="muted">Known crawl gaps are listed below. These routes were not analysed.</p><ul class="recommendation-list">${details.join("")}</ul>`
                : status === "completed"
                    ? '<p class="muted">All pages discovered within the configured crawl scope were visited successfully.</p>'
                    : '<p class="muted">Coverage details are incomplete for this scan.</p>'}
            ${Math.max(0, Number(coverage.discovered_links_not_queued || 0) - Math.min(truncated.length, 20))
                ? `<p class="muted">${Math.max(0, Number(coverage.discovered_links_not_queued || 0) - Math.min(truncated.length, 20))} additional omitted links are not displayed.</p>`
                : ""}
        </section>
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

    if (security.risk_score === null || security.risk_score === undefined) {
        return `
            <section class="card span-5">
                <p class="card__title">Security rating</p>
                <p class="empty">No rating yet. It appears after this system's first complete scan.</p>
            </section>
        `;
    }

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


/* "10 D" reads as a typo in a sentence; spell the compact age out. */
function openFor(age) {
    const match = /^(\d+) ([DMY])$/.exec(age);

    if (!match) {
        return "";
    }

    const unit = { D: "day", M: "month", Y: "year" }[match[2]];

    return `open ${match[1]} ${unit}${match[1] === "1" ? "" : "s"}`;
}


function actionRow(finding) {
    const link = `/finding-detail.html?application=${encodeURIComponent(applicationId)}&finding=${encodeURIComponent(finding.id || "")}`;

    const meta = [titleCase(finding.severity), finding.location, openFor(findingAge(finding.detected_at))]
        .filter(Boolean)
        .map(escapeHtml)
        .join(" · ");

    return `
        <a class="attention__item" href="${link}">
            <span class="row-title">${escapeHtml(finding.title)}</span>
            <span class="row-meta">${meta}</span>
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
            <div class="card__head"><h2>Objectives</h2><a class="chip" href="/manage-systems.html">Edit objectives</a></div>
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

function lowCodeDimensionRow(name, dimension) {
    const score = dimension.score === null || dimension.score === undefined
        ? "Unavailable"
        : `${dimension.score}/100`;
    const state = titleCase(dimension.status || "unavailable");
    const limitations = (dimension.limitations || []).slice(0, 3);
    return `
        <div class="target-dimension">
            <div class="target-dimension__head">
                <strong>${escapeHtml(titleCase(name.replace(/_/g, " ")))}</strong>
                <span class="pill">${escapeHtml(score)} · ${escapeHtml(state)}</span>
            </div>
            <p class="muted">${escapeHtml(dimension.formula || "No scoring formula supplied.")}</p>
            ${limitations.length ? `<ul class="target-limitations">${limitations.map(item => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : ""}
        </div>
    `;
}



function lowCodeVerificationMarkup(recommendation) {
    const verification = recommendation.verification_step || {};
    if (!verification.step && !verification.expected_result) return "";
    return `
        <div class="low-code-recommendation__verification">
            <strong>Verify</strong>
            <p>${escapeHtml(verification.step || "Re-run the platform model analysis.")}</p>
            <p class="muted">${escapeHtml(verification.expected_result || "")}</p>
        </div>
    `;
}


function lowCodeRecommendationRow(recommendation) {
    return `
        <article class="low-code-recommendation">
            <div class="low-code-recommendation__head">
                <strong>${escapeHtml(recommendation.title || recommendation.rule_id || "Platform recommendation")}</strong>
                <span class="pill">${escapeHtml(recommendation.priority || "Review")}</span>
            </div>
            <p>${escapeHtml(recommendation.action || recommendation.recommendation || "Review the finding evidence.")}</p>
            ${lowCodeVerificationMarkup(recommendation)}
        </article>
    `;
}


function lowCodeRecommendationsMarkup(platform, recommendations) {
    const prefix = platform === "Mendix" ? "MXSEC-" : "OSSEC-";
    const items = (recommendations || []).filter(item =>
        String(item.rule_id || "").startsWith(prefix)
    ).slice(0, 8);
    if (!items.length) return "";
    return `
        <div class="low-code-recommendations">
            <h3>Platform remediation and verification</h3>
            ${items.map(lowCodeRecommendationRow).join("")}
        </div>
    `;
}


function lowCodeHealthCard(health, recommendations) {
    const score = health.score === null || health.score === undefined ? "Not scored" : `${health.score}/100`;
    const dimensions = health.dimensions || {};
    const status = titleCase(health.status || "unavailable");
    const comparison = health.comparison || {};
    const limitations = (health.limitations || []).slice(0, 5);
    const projects = health.projects || [];
    const projectRows = projects.map(project => {
        const projectHealth = project.health || {};
        const projectScore = projectHealth.score === null || projectHealth.score === undefined
            ? "Not scored"
            : `${projectHealth.score}/100`;
        return `
            <tr>
                <td>${escapeHtml(project.path || "Mendix project")}</td>
                <td>${escapeHtml(projectScore)}</td>
                <td>${escapeHtml(titleCase(projectHealth.status || "unavailable"))}</td>
                <td>${escapeHtml(projectHealth.grade || "—")}</td>
            </tr>
        `;
    }).join("");
    const projectPanel = projects.length ? `
        <div class="table-wrap low-code-projects">
            <h3>Per-project Mendix health</h3>
            <table class="data">
                <thead><tr><th>Project</th><th>Score</th><th>Evidence status</th><th>Grade</th></tr></thead>
                <tbody>${projectRows}</tbody>
            </table>
        </div>
    ` : health.project ? `<p class="muted">Model project: <code>${escapeHtml(health.project)}</code></p>` : "";
    return `
        <section class="card low-code-health">
            <div class="card__head">
                <h2>Low-code platform health</h2>
                <span class="pill">${escapeHtml(health.platform || "Low-code")} · ${escapeHtml(status)}</span>
            </div>
            <div class="low-code-health__score">
                <strong>${escapeHtml(score)}</strong>
                <span>Grade ${escapeHtml(health.grade || "—")}</span>
            </div>
            <p class="card__subtitle">This is a separate model-health measure, not the generic application security score. It uses only evidence recorded by the platform scan.</p>
            ${projectPanel}
            ${Object.entries(dimensions).map(([name, dimension]) => lowCodeDimensionRow(name, dimension || {})).join("")}
            ${lowCodeRecommendationsMarkup(health.platform, recommendations)}
            ${limitations.length ? `<details class="target-limitations"><summary>Coverage limitations (${limitations.length})</summary><ul>${limitations.map(item => `<li>${escapeHtml(item)}</li>`).join("")}</ul></details>` : ""}
            <p class="muted">Comparison: ${comparison.allowed ? "comparable only within the same platform and model version group" : "not comparable yet; complete and measured model evidence is required"}.</p>
            <p class="muted">Comparison group: <code>${escapeHtml(health.comparison_group || "unverified")}</code></p>
        </section>
    `;
}


function targetSourceDescription(target) {
    const labels = {
        url: "URL",
        repository: "GitHub repository",
        mendix: "Mendix model export",
        outsystems: "OutSystems model export",
    };
    return labels[target.type] || "Scan target";
}


function targetResultMarkup(target) {
    const last = target.last_scan || {};
    const status = titleCase(target.status || "pending");
    const scanLink = last.application_id
        ? `<a href="/system-security.html?application=${encodeURIComponent(last.application_id)}">Open scan result</a>`
        : "";
    const actionsLink = last.actions_url
        ? `<a href="${escapeHtml(last.actions_url)}" target="_blank" rel="noopener">GitHub Actions</a>`
        : "";
    return `
        <div class="target-result">
            <span class="pill">${escapeHtml(status)}</span>
            <span class="row-meta">${last.completed_at ? escapeHtml(formatDateTime(last.completed_at)) : "Not scanned yet"}</span>
            ${last.error ? `<span class="notice notice--warning">${escapeHtml(last.error)}</span>` : ""}
            <div class="button-row">${scanLink} ${actionsLink}</div>
        </div>
    `;
}


function targetModelEditor(target) {
    if (!["mendix", "outsystems"].includes(target.type)) return "";
    return `
        <details class="target-model-input">
            <summary>Model export input</summary>
            <label for="target-model-${escapeHtml(target.id)}">Paste the JSON export for this target</label>
            <textarea id="target-model-${escapeHtml(target.id)}" data-target-model="${escapeHtml(target.id)}" rows="5" spellcheck="false" placeholder='{"model": {...}}'></textarea>
            <p class="muted">Paste the raw exported model JSON. SecGuard stores the analysed result and provenance; it does not upload native .mpr or .oml files through this form.</p>
        </details>
    `;
}


function targetRow(target) {
    const disabled = !target.enabled;
    const modelTarget = ["mendix", "outsystems"].includes(target.type);
    const repositoryTarget = target.type === "repository";
    const scheduleLocked = modelTarget || repositoryTarget;
    const schedule = repositoryTarget
        ? "Daily (GitHub Actions)"
        : target.schedule === "daily" ? "Daily" : "Manual";
    const pauseLabel = disabled ? "Resume" : "Pause";
    const label = target.label || targetSourceDescription(target);
    const scheduleOptions = repositoryTarget
        ? '<option value="daily" selected>Daily (GitHub Actions)</option>'
        : modelTarget
            ? '<option value="manual" selected>Manual</option>'
            : `
                <option value="manual" ${target.schedule === "daily" ? "" : "selected"}>Manual</option>
                <option value="daily" ${target.schedule === "daily" ? "selected" : ""}>Daily</option>
            `;
    return `
        <article class="scan-target" data-target-row="${escapeHtml(target.id)}" data-target-type="${escapeHtml(target.type)}" data-target-enabled="${Boolean(target.enabled)}">
            <div class="scan-target__head">
                <div>
                    <strong>${escapeHtml(label)}</strong>
                    <div class="row-meta">${escapeHtml(targetSourceDescription(target))} · ${escapeHtml(target.source || "")} · ${schedule}</div>
                </div>
                <div class="button-row">
                    <button class="button button--ghost" type="button" data-target-action="toggle" data-target-id="${escapeHtml(target.id)}" data-enabled="${disabled}">${pauseLabel}</button>
                    <button class="button button--ghost" type="button" data-target-action="run" data-target-id="${escapeHtml(target.id)}" ${disabled ? "disabled" : ""}>Run scan</button>
                    <button class="button button--danger" type="button" data-target-action="remove" data-target-id="${escapeHtml(target.id)}">Remove</button>
                </div>
            </div>
            <details class="target-edit">
                <summary>Edit target settings</summary>
                <label for="target-label-${escapeHtml(target.id)}">Target label</label>
                <input id="target-label-${escapeHtml(target.id)}" data-target-label maxlength="120" value="${escapeHtml(label)}" required>
                <label for="target-schedule-${escapeHtml(target.id)}">Schedule</label>
                <select id="target-schedule-${escapeHtml(target.id)}" data-target-schedule ${scheduleLocked ? "disabled" : ""}>
                    ${scheduleOptions}
                </select>
                ${repositoryTarget
                    ? '<p class="muted">Repository schedules are managed by the installed GitHub Actions workflow; SecGuard can dispatch an individual or all-target run.</p>'
                    : modelTarget
                        ? '<p class="muted">Model exports require a manual scan because their source export and toolchain are customer-specific.</p>'
                        : '<p class="muted">Daily URL scans are run by the protected SecGuard scheduler; manual scans remain available at any time.</p>'}
                <div class="button-row">
                    <button class="button button--ghost" type="button" data-target-action="save" data-target-id="${escapeHtml(target.id)}">Save settings</button>
                </div>
            </details>
            ${targetResultMarkup(target)}
            ${targetModelEditor(target)}
            <details class="target-history">
                <summary>Scan history (${(target.history || []).length})</summary>
                <ol>${(target.history || []).slice().reverse().map(item => `
                    <li>${escapeHtml(titleCase(item.status || "unknown"))} · ${escapeHtml(formatDateTime(item.completed_at))} · ${item.application_id ? `<a href="/system-security.html?application=${encodeURIComponent(item.application_id)}">result</a>` : "No child scan record"} ${item.error ? `· ${escapeHtml(item.error)}` : ""}</li>
                `).join("") || "<li>No scan history.</li>"}</ol>
            </details>
        </article>
    `;
}


function hybridTargetsCard(application, targetData) {
    const targets = targetData?.targets || application.scan_targets || [];
    const summary = targetData?.summary || application.target_summary || {};
    const typeOptions = [
        ["url", "Application URL"],
        ["repository", "GitHub repository"],
        ["mendix", "Mendix model export"],
        ["outsystems", "OutSystems model export"],
    ];
    return `
        <section class="card hybrid-targets" id="hybrid-targets">
            <div class="card__head">
                <h2>Application scan targets</h2>
                <span class="pill">${escapeHtml(titleCase(summary.status || "pending"))} · ${escapeHtml(summary.enabled_targets ?? targets.filter(item => item.enabled).length)} active</span>
            </div>
            <p class="card__subtitle">Group the URL, source repository and low-code model under this application. Each target keeps its own findings, history and provenance.</p>
            <div class="kpi">
                ${metric("Targets", summary.target_count ?? targets.length)}
                ${metric("Completed", summary.completed_targets ?? 0)}
                ${metric("Partial", summary.partial_targets ?? 0)}
                ${metric("Failed", summary.failed_targets ?? 0)}
            </div>
            <div class="target-list">${targets.length ? targets.map(targetRow).join("") : '<p class="muted">No additional targets have been added yet.</p>'}</div>
            <form id="addScanTarget" class="target-add-form">
                <h3>Add a scan target</h3>
                <div class="grid-two">
                    <label>Target type
                        <select name="type">
                            ${typeOptions.map(([value, label]) => `<option value="${value}">${label}</option>`).join("")}
                        </select>
                    </label>
                    <label>Target label (optional)
                        <input name="label" type="text" maxlength="120" placeholder="Production API, Customer model…">
                    </label>
                </div>
                <label>Target source
                    <input name="source" type="text" required placeholder="https://example.com, owner/repo, model file name…">
                </label>
                <div class="button-row">
                    <button class="button" type="submit">Add target</button>
                    <button class="button button--ghost" type="button" id="scanAllTargets" ${targets.some(item => !item.enabled) ? "" : ""}>Scan all enabled targets</button>
                </div>
                <p class="muted">URL targets use SSRF-protected discovery; repositories require GitHub sign-in, write access and a registered SecGuard workflow. Model exports are manual and require JSON input.</p>
            </form>
            <div id="targetFeedback" aria-live="polite"></div>
        </section>
    `;
}


async function targetRequest(url, method, payload) {
    const response = await apiFetch(url, {
        method,
        headers: { "Content-Type": "application/json" },
        body: payload === undefined ? undefined : JSON.stringify(payload),
    });
    const data = await readJson(response);
    if (!response.ok) {
        throw new Error(failureMessage(response, data, "The scan target request failed."));
    }
    return data;
}


function modelPayloadForTarget(container, targetId, targetType) {
    if (!["mendix", "outsystems"].includes(targetType)) return {};
    const input = container.querySelector(`textarea[data-target-model="${targetId}"]`);
    const raw = input ? input.value.trim() : "";
    if (!raw) throw new Error("Paste the exported model JSON before running this model target.");
    let model;
    try {
        model = JSON.parse(raw);
    } catch {
        throw new Error("The model export is not valid JSON.");
    }
    if (!model || typeof model !== "object" || Array.isArray(model)) {
        throw new Error("The model export must be a JSON object.");
    }
    return { name: targetId, model };
}


function wireTargetManager(application) {
    const container = document.getElementById("hybrid-targets");
    if (!container) return;
    const endpoint = `/api/applications/${encodeURIComponent(application.id)}/targets`;
    const feedback = container.querySelector("#targetFeedback");

    const showFeedback = (error, message) => {
        feedback.className = error ? "notice notice--error" : "notice notice--success";
        feedback.textContent = message;
    };

    container.querySelector("#addScanTarget").addEventListener("submit", async event => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const button = event.currentTarget.querySelector('button[type="submit"]');
        button.disabled = true;
        try {
            await targetRequest(endpoint, "POST", {
                type: form.get("type"),
                source: form.get("source"),
                label: form.get("label"),
            });
            await load();
        } catch (error) {
            showFeedback(true, error.message);
        } finally {
            button.disabled = false;
        }
    });

    container.querySelector("#scanAllTargets").addEventListener("click", async event => {
        event.currentTarget.disabled = true;
        try {
            const models = {};
            for (const row of container.querySelectorAll("[data-target-row]")) {
                if (row.dataset.targetEnabled !== "true") continue;
                const id = row.dataset.targetRow;
                const targetType = row.dataset.targetType;
                if (!["mendix", "outsystems"].includes(targetType)) continue;
                try {
                    models[id] = modelPayloadForTarget(row, id, targetType);
                } catch (error) {
                    throw new Error(`${targetSourceDescription({ type: targetType })} target ${id}: ${error.message}`);
                }
            }
            await targetRequest(`${endpoint}/scan`, "POST", { models });
            await load();
        } catch (error) {
            showFeedback(true, error.message);
        } finally {
            event.currentTarget.disabled = false;
        }
    });

    container.querySelectorAll("[data-target-action]").forEach(button => {
        button.addEventListener("click", async event => {
            const control = event.currentTarget;
            const targetId = control.dataset.targetId;
            const action = control.dataset.targetAction;
            const row = container.querySelector(`[data-target-row="${targetId}"]`);
            control.disabled = true;
            try {
                if (action === "remove") {
                    if (!window.confirm("Remove this target from the application? Its child scan records remain stored separately.")) return;
                    await targetRequest(`${endpoint}/${encodeURIComponent(targetId)}`, "DELETE");
                } else if (action === "toggle") {
                    await targetRequest(`${endpoint}/${encodeURIComponent(targetId)}`, "PATCH", {
                        enabled: control.dataset.enabled === "true",
                    });
                } else if (action === "save") {
                    const labelInput = row.querySelector("[data-target-label]");
                    const scheduleInput = row.querySelector("[data-target-schedule]");
                    const label = labelInput?.value.trim() || "";
                    if (!label) throw new Error("Target label must contain 1 to 120 characters.");
                    const changes = { label };
                    if (scheduleInput && !scheduleInput.disabled) {
                        changes.schedule = scheduleInput.value;
                    }
                    await targetRequest(`${endpoint}/${encodeURIComponent(targetId)}`, "PATCH", changes);
                } else if (action === "run") {
                    const target = (application.scan_targets || []).find(item => item.id === targetId);
                    const payload = target ? modelPayloadForTarget(row, targetId, target.type) : {};
                    await targetRequest(`${endpoint}/${encodeURIComponent(targetId)}/scan`, "POST", payload);
                }
                await load();
            } catch (error) {
                showFeedback(true, error.message);
            } finally {
                control.disabled = false;
            }
        });
    });
}


function render(application, statistics, system, findings, objectiveRecords, targetData) {
    const surface = application.attack_surface || {};

    const security = application.security || {};

    const partial = ["partial", "certificate_rejected"].includes(application.status);

    view.innerHTML = `
        ${pageHeading("SYSTEM / SUMMARY", application.name || "System summary", "Review the latest scan and system details.")}
        ${application.status === "certificate_rejected"
            ? `<div class="notice notice--warning">
                    Only the TLS findings were recorded: the certificate of
                    ${escapeHtml(application.final_url)} was rejected, so no
                    HTTP response was ever observed.
                </div>`
            : partial
                ? '<div class="notice notice--warning">This URL scan is partial. Known crawl failures and routes omitted by the page limit are shown in URL crawl coverage below; do not treat this result as fully analysed.</div>'
                : ""}

        ${summaryTop(application, findings, system, objectiveRecords)}
        ${hybridTargetsCard(application, targetData)}
        ${application.health?.low_code ? lowCodeHealthCard(application.health.low_code, security.recommendations || []) : ""}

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

        ${crawlCoverageCard(surface.coverage)}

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
        const [details, summary, findingsPayload, objectiveRecords, targetsPayload] = await Promise.all([
            getJson(
                `/api/applications/${encodeURIComponent(applicationId)}`
            ),
            getJson("/api/portfolio/summary"),
            getJson(
                `/api/applications/${encodeURIComponent(applicationId)}/findings`
            ),
            getJson("/api/objective-records").catch(() => ({ records: [], measurement_window_days: 30 })),
            getJson(`/api/applications/${encodeURIComponent(applicationId)}/targets`).catch(() => ({ targets: [], summary: {} })),
        ]);

        details.application.scan_targets = targetsPayload.targets || details.application.scan_targets || [];
        render(
            details.application,
            details.model_statistics,
            summary.systems.find(system =>
                system.history.some(entry => entry.id === applicationId)
            ),
            findingsPayload.findings || [],
            objectiveRecords,
            targetsPayload
        );
        wireTargetManager(details.application);
    } catch (error) {
        renderLoadError(view, error, "Could not load the system.");
    }
}


load();
