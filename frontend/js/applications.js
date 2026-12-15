/*
|--------------------------------------------------------------------------
| Manage systems
|--------------------------------------------------------------------------
| Applications whose GitHub repository the signed-in user can read, each
| with its latest SecGuard scan. Other applications are never returned.
*/

let view = null;
async function monitorFirstScan(repositoryName, previousUpdatedAt, requestedAt) {
    const [owner, name] = repositoryName.split("/");
    const statusUrl = `/api/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/scan-status`;
    let completedWithoutReport = 0;

    for (let attempt = 0; attempt < 40; attempt += 1) {
        await new Promise(resolve => window.setTimeout(resolve, 15000));
        try {
            const status = await getJson(statusUrl);
            const run = status.run;
            const progress = document.getElementById("firstScanProgress");
            if (!run || !run.created_at || Date.parse(run.created_at) < requestedAt - 60000) {
                if (progress) progress.textContent = `Waiting for GitHub Actions to create the run… (${attempt + 1}/40)`;
                continue;
            }

            if (run.status === "completed" && run.conclusion !== "success") {
                const failed = (run.failed_steps || []).join("; ") || run.conclusion || "Workflow failed";
                if (progress) progress.textContent = `First scan failed: ${failed}. Open the workflow link above for details.`;
                return "failed";
            }

            if (run.status === "completed" && run.conclusion === "success") {
                const latest = await getJson("/api/repositories");
                const current = latest.repositories.find(
                    item => item.name.toLowerCase() === repositoryName.toLowerCase()
                )?.latest_scan;
                if (current?.updated_at && current.updated_at !== previousUpdatedAt) {
                    return "received";
                }
                completedWithoutReport += 1;
                if (completedWithoutReport >= 2) {
                    if (progress) {
                        progress.textContent = (
                            "GitHub Actions succeeded, but SecGuard did not receive a new report. "
                            + "Check the report upload step and repository OIDC registration."
                        );
                    }
                    return "missing_report";
                }
            } else if (progress) {
                progress.textContent = `First scan ${run.status}: ${run.completed_steps}/${run.total_steps} steps (${run.progress_percent}%).`;
            }
        } catch {
            // Temporary API/network failures should not erase the workflow status.
        }
    }

    const progress = document.getElementById("firstScanProgress");
    if (progress) {
        progress.textContent = "No new report arrived after 10 minutes. Open the workflow link above and inspect the upload/authentication step.";
    }
    return "timeout";
}


let teamsData = { teams: [] };



function objectiveScopeOptions(selected = "portfolio") {
    return `
        <option value="portfolio" ${selected === "portfolio" ? "selected" : ""}>Portfolio</option>
        <option value="system" ${selected === "system" ? "selected" : ""}>Single system</option>
    `;
}


function objectiveSystemOptions(data, selected = "") {
    return data.applications.map(application => `
        <option value="${escapeHtml(application.id)}" ${selected === application.id ? "selected" : ""}>
            ${escapeHtml(application.name)} · ${escapeHtml(application.platform)}
        </option>
    `).join("");
}


function objectiveRecordStatus(progress) {
    const status = String(progress.status || "unmeasured");
    const variant = status === "met" ? "pill--met"
        : ["missed", "overdue", "stale"].includes(status) ? "pill--missed" : "";
    const actual = progress.actual === null || progress.actual === undefined
        ? "No current measurement"
        : `Actual: ${progress.actual}`;
    const source = progress.scan_id ? `Source scan ${progress.scan_id} · ${formatDateTime(progress.scan_updated_at)}` : "No source scan recorded";
    return `<span class="pill ${variant}">${escapeHtml(titleCase(status))}</span>
        <span class="row-meta">${escapeHtml(actual)}</span>
        <span class="row-meta">${escapeHtml(source)}</span>
        <span class="row-meta">${escapeHtml(progress.reason || (progress.freshness === "fresh" ? "Fresh scan evidence" : "Scan evidence unavailable"))}</span>`;
}


function objectiveRecordsCard(data) {
    const rows = (data.records || []).map(record => {
        const entry = data.catalogue[record.metric] || {};
        const progress = record.progress || {};
        const system = record.scope === "system" ? record.system_name : "All visible systems";
        const history = (record.history || []).map(item => `
            <li><strong>${escapeHtml(titleCase(item.action))}</strong> ·
                ${escapeHtml(item.actor)} · ${escapeHtml(formatDateTime(item.at))}
            </li>
        `).join("");
        const scanHistory = (progress.history || []).map(point => `
            <li>${escapeHtml(formatDateTime(point.scan_updated_at))} ·
                ${escapeHtml(titleCase(point.status || "unmeasured"))} ·
                ${escapeHtml(point.actual === null || point.actual === undefined ? "No metric" : String(point.actual))}
            </li>
        `).join("");
        const edit = data.can_edit && record.status !== "retired" ? `
            <details class="objective-record-edit">
                <summary>Edit objective</summary>
                <form data-objective-update="${escapeHtml(record.id)}" class="objectives-form">
                    <div class="field"><label>Name</label><input name="name" maxlength="120" required value="${escapeHtml(record.name)}"></div>
                    <div class="field"><label>Metric</label><select name="metric" required>
                        ${Object.entries(data.catalogue).map(([key, item]) => `<option value="${escapeHtml(key)}" ${key === record.metric ? "selected" : ""}>${escapeHtml(item.label)}</option>`).join("")}
                    </select></div>
                    <div class="field"><label>Target</label><input name="target" type="number" min="${entry.min}" max="${entry.max}" step="${entry.kind === "stars" ? "0.1" : "1"}" required value="${escapeHtml(String(record.target))}"></div>
                    <div class="field"><label>Scope</label><select name="scope">${objectiveScopeOptions(record.scope)}</select></div>
                    <div class="field"><label>System</label><select name="application_id"><option value="">Select system</option>${objectiveSystemOptions(data, record.application_id)}</select></div>
                    <div class="field"><label>Owner</label><input name="owner" maxlength="80" value="${escapeHtml(record.owner || "")}"></div>
                    <div class="field"><label>Due date</label><input name="due_date" type="date" value="${escapeHtml(record.due_date || "")}"></div>
                    <div class="field"><label>Description</label><input name="description" maxlength="500" value="${escapeHtml(record.description || "")}"></div>
                    <div class="toolbar"><button class="button" type="submit">Save changes</button></div>
                </form>
            </details>
            <button class="button button--ghost" type="button" data-objective-retire="${escapeHtml(record.id)}">Retire</button>
        ` : '<span class="muted">Read only</span>';
        return `
            <tr>
                <td data-label="Objective"><strong>${escapeHtml(record.name)}</strong><div class="row-meta">${escapeHtml(entry.label || record.metric)}</div></td>
                <td data-label="Scope">${escapeHtml(system)}</td>
                <td data-label="Target">${escapeHtml(String(record.target))}</td>
                <td data-label="Owner">${escapeHtml(record.owner || "Unassigned")}</td>
                <td data-label="Due date">${escapeHtml(record.due_date || "No due date")}</td>
                <td data-label="Progress">${objectiveRecordStatus(progress)}</td>
                <td data-label="Actions">${edit}
                    <details><summary>Scan history (${(progress.history || []).length})</summary><ol>${scanHistory || "<li>No historical scan data.</li>"}</ol></details>
                    <details><summary>Audit history (${(record.history || []).length})</summary><ol>${history}</ol></details>
                </td>
            </tr>
        `;
    }).join("");
    const form = data.can_edit ? `
        <form id="objectiveRecordCreate" class="objectives-form">
            <div class="field"><label for="objectiveRecordName">Objective name</label><input id="objectiveRecordName" name="name" maxlength="120" required placeholder="e.g. No critical vulnerabilities"></div>
            <div class="field"><label for="objectiveRecordMetric">Metric</label><select id="objectiveRecordMetric" name="metric" required>
                ${Object.entries(data.catalogue).map(([key, item]) => `<option value="${escapeHtml(key)}">${escapeHtml(item.label)}</option>`).join("")}
            </select></div>
            <div class="field"><label for="objectiveRecordTarget">Target</label><input id="objectiveRecordTarget" name="target" type="number" min="0" max="10000" step="1" required value="0"></div>
            <div class="field"><label for="objectiveRecordScope">Scope</label><select id="objectiveRecordScope" name="scope">${objectiveScopeOptions()}</select></div>
            <div class="field"><label for="objectiveRecordSystem">System</label><select id="objectiveRecordSystem" name="application_id"><option value="">Select system</option>${objectiveSystemOptions(data)}</select></div>
            <div class="field"><label for="objectiveRecordOwner">Owner</label><input id="objectiveRecordOwner" name="owner" maxlength="80" placeholder="Team or accountable owner"></div>
            <div class="field"><label for="objectiveRecordDue">Due date</label><input id="objectiveRecordDue" name="due_date" type="date"></div>
            <div class="field"><label for="objectiveRecordDescription">Description</label><input id="objectiveRecordDescription" name="description" maxlength="500"></div>
            <div class="toolbar"><button class="button" type="submit">Create objective</button></div>
        </form>
        <div id="objectiveRecordNotice" aria-live="polite"></div>
    ` : "";
    return `
        <section class="card">
            <div class="card__head"><h2>Governed objectives</h2><span class="muted">${(data.records || []).filter(item => item.status === "active").length} active</span></div>
            <p class="card__subtitle">Progress uses complete scan evidence no older than ${Number(data.measurement_window_days || 30)} days. Missing, incomplete or stale evidence is never treated as a pass.</p>
            <p class="row-meta">Portfolio counts are summed across visible systems. Health and maintainability scores use the arithmetic mean of measured systems; portfolio progress is unavailable if any visible system lacks a fresh complete scan.</p>
            ${form}
            <div class="table-wrap"><table class="data" aria-describedby="applicationsRange">
                <thead><tr><th>Objective</th><th>Scope</th><th>Target</th><th>Owner</th><th>Due date</th><th>Progress</th><th>Actions</th></tr></thead>
                <tbody>${rows || '<tr><td colspan="7" class="empty">No governed objectives have been created.</td></tr>'}</tbody>
            </table></div>
        </section>
    `;
}


function bindObjectiveRecords() {
    const configureForm = form => {
        const metric = form.querySelector('[name="metric"]');
        const target = form.querySelector('[name="target"]');
        const scope = form.querySelector('[name="scope"]');
        const system = form.querySelector('[name="application_id"]');
        const applyMetric = () => {
            const entry = objectiveRecordsData.catalogue[metric?.value] || {};
            if (!target || !entry) return;
            target.min = entry.min ?? 0;
            target.max = entry.max ?? 10000;
            target.step = entry.kind === "stars" ? "0.1" : "1";
            const value = Number(target.value);
            if (target.value !== "" && (value < Number(target.min) || value > Number(target.max))) {
                target.value = String(target.min);
            }
        };
        metric?.addEventListener("change", applyMetric);
        scope?.addEventListener("change", () => {
            if (system) system.required = scope.value === "system";
        });
        applyMetric();
        if (system && scope) system.required = scope.value === "system";
    };
    document.querySelectorAll("#objectiveRecordCreate, [data-objective-update]").forEach(configureForm);
    const createForm = document.getElementById("objectiveRecordCreate");
    createForm?.addEventListener("submit", async event => {
        event.preventDefault();
        const payload = Object.fromEntries(new FormData(createForm).entries());
        payload.target = Number(payload.target);
        try {
            const response = await apiFetch("/api/objective-records", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
            });
            const result = await response.json();
            if (!response.ok) throw new Error(result.error || "Could not create the objective.");
            await load();
        } catch (error) {
            const notice = document.getElementById("objectiveRecordNotice");
            if (notice) notice.innerHTML = `<div class="notice notice--error">${escapeHtml(error.message)}</div>`;
        }
    });
    document.querySelectorAll("[data-objective-update]").forEach(form => {
        form.addEventListener("submit", async event => {
            event.preventDefault();
            const payload = Object.fromEntries(new FormData(form).entries());
            payload.target = Number(payload.target);
            try {
                const response = await apiFetch(`/api/objective-records/${encodeURIComponent(form.dataset.objectiveUpdate)}`, {
                    method: "PATCH",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(payload),
                });
                const result = await response.json();
                if (!response.ok) throw new Error(result.error || "Could not update the objective.");
                await load();
            } catch (error) {
                const notice = document.getElementById("objectiveRecordNotice");
                if (notice) notice.innerHTML = `<div class="notice notice--error">${escapeHtml(error.message)}</div>`;
                else window.alert(error.message);
            }
        });
    });
    document.querySelectorAll("[data-objective-retire]").forEach(button => {
        button.addEventListener("click", async () => {
            if (!window.confirm("Retire this objective? Its audit history will be retained.")) return;
            button.disabled = true;
            try {
                const response = await apiFetch(`/api/objective-records/${encodeURIComponent(button.dataset.objectiveRetire)}/retire`, { method: "POST" });
                const result = await response.json();
                if (!response.ok) throw new Error(result.error || "Could not retire the objective.");
                await load();
            } catch (error) {
                button.disabled = false;
                window.alert(error.message);
            }
        });
    });
}


function mendixCoverageSummary(coverage) {
    const total = Number(coverage.mendix_projects || 0);
    if (!total) return "";
    const exported = Number(coverage.mendix_projects_exported ?? coverage.mendix_projects_analyzed ?? 0);
    const partial = Number(coverage.mendix_projects_partial_model_coverage || 0);
    const unknown = Number(coverage.mendix_projects_coverage_unknown || 0);
    const parts = [`${exported}/${total} Mendix project exports`];
    if (partial) parts.push(`${partial} with partial model coverage`);
    if (unknown) parts.push(`${unknown} with unknown model coverage`);
    return parts.join(" · ");
}


function applicationRow(repository) {
    const scan = repository.latest_scan;

    const health = scan && scan.health ? scan.health.overall || {} : {};

    const label = repository.display_name || systemName(repository.name);
    const scanStatus = scan && scan.scan && scan.scan.status
        ? String(scan.scan.status)
        : scan ? "completed" : "";
    const scanCoverage = scan && scan.scan && scan.scan.coverage
        ? scan.scan.coverage
        : {};
    const scanMeta = scan
        ? `<span class="pill ${scanStatus === "partial" ? "pill--missed" : "pill--met"}">${escapeHtml(scanStatus)}</span>
           <span class="row-meta">${[
               `${Number(scanCoverage.dependencies || 0)} dependencies`,
               mendixCoverageSummary(scanCoverage),
           ].filter(Boolean).map(escapeHtml).join(" · ")}</span>`
        : "";

    const title = scan
        ? `<a class="row-title" href="/application-health.html?application=${encodeURIComponent(scan.id)}">
               ${escapeHtml(label)}
           </a>`
        : `<span class="row-title">${escapeHtml(label)}</span>`;

    return `
        <tr>
            <td data-label="Application">
                <div>
                    ${title}
                    <div class="row-meta">
                        ${repository.private === null
                            ? ""
                            : repository.private ? "Private" : "Public"}
                        ${repository.description
                            ? ` · ${escapeHtml(repository.description)}`
                            : ""}
                    </div>
                    ${scanMeta}
                </div>
            </td>

            <td data-label="Team">
                ${(repository.teams || []).length
                    ? repository.teams.map(team => escapeHtml(team.name)).join(", ")
                    : '<span class="muted">-</span>'}
            </td>

            <td data-label="Health">
                <span class="user-chip">
                    ${gradeBadge(health.grade, true)}
                    ${health.score !== undefined
                        ? `<span>${Number(health.score)}/100</span>`
                        : ""}
                </span>
            </td>

            <td data-label="Maintainability">
                ${scan && scan.maintainability !== null && scan.maintainability !== undefined
                    ? ratingMarkup(scan.maintainability)
                    : '<span class="muted">-</span>'}
            </td>

            <td data-label="Objectives">
                ${objectivesCell(scan)}
            </td>

            <td data-label="Findings">
                ${scan
                    ? severityChips(scan.severity_counts)
                    : '<span class="muted">Not scanned yet</span>'}
            </td>

            <td data-label="Last scan">
                ${escapeHtml(scan ? formatDateTime(scan.updated_at) : "-")}
            </td>

            <td data-label="Actions">
                ${repository.can_trigger
                    ? `<button
                           class="button button--ghost"
                           type="button"
                           data-scan="${escapeHtml(repository.name)}"
                       >Run scan</button>`
                    : ""}
            </td>
        </tr>
    `;
}


async function fetchWorkflowRefreshPage(offset) {
    const response = await apiFetch(
        `/api/repositories/refresh-workflows?offset=${offset}`,
        { method: "POST" }
    );
    const result = await readJson(response);
    if (!response.ok || !result.success) {
        throw new Error(failureMessage(response, result, "Could not refresh registered scan workflows."));
    }
    return result;
}


function mergeWorkflowRefreshTotals(totals, result) {
    totals.checked += Number(result.checked || 0);
    for (const key of ["updated", "current", "incomplete", "skipped", "failed"]) {
        totals[key].push(...(result[key] || []));
    }
}


function workflowRefreshNoticeMarkup(totals) {
    const problems = totals.incomplete.length + totals.skipped.length + totals.failed.length;
    const details = [
        ...totals.incomplete.map(item => `${item.repository}: ${(item.issues || []).join(", ")}`),
        ...totals.skipped.map(item => `${item.repository}: skipped (${item.reason})`),
        ...totals.failed.map(item => `${item.repository}: ${item.reason}`),
    ];
    const message = `Checked ${totals.checked} registered workflows. Updated ${totals.updated.length}; already current ${totals.current.length}; needs attention ${problems}.`;
    return `
        <div class="notice ${problems ? "notice--warning" : "notice--success"}" role="status">
            <strong>${escapeHtml(message)}</strong>
            ${details.length ? `<ul>${details.map(item => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : ""}
        </div>
    `;
}


async function refreshAllRegisteredWorkflows(button, notice) {
    button.disabled = true;
    notice.innerHTML = '<div class="notice notice--info" role="status">Checking registered repositories and refreshing known legacy SecGuard workflow pins…</div>';
    const totals = {
        checked: 0,
        updated: [],
        current: [],
        incomplete: [],
        skipped: [],
        failed: [],
    };
    try {
        let offset = 0;
        while (offset !== null) {
            const result = await fetchWorkflowRefreshPage(offset);
            mergeWorkflowRefreshTotals(totals, result);
            offset = result.next_offset;
        }
        notice.innerHTML = workflowRefreshNoticeMarkup(totals);
    } catch (error) {
        notice.innerHTML = `
            <div class="notice notice--error" role="alert">${escapeHtml(error.message || "Could not refresh registered scan workflows.")}</div>
        `;
    } finally {
        button.disabled = false;
    }
}


function render(data, settings) {
    const scanned = data.repositories.filter(item => item.latest_scan);
    view.innerHTML = `
        <div class="applications-page">
            <header class="applications-heading">
                <div>
                    <div class="eyebrow">WORKSPACE ADMINISTRATION</div>
                    <h1>Manage systems</h1>
                    <p>Configure connected systems, teams and objectives. Use Portfolio for ranked systems, health trends and portfolio-wide progress.</p>
                </div>
                <div class="applications-heading__actions">
                    <button class="button button--ghost" id="refreshScanWorkflows" type="button">Refresh scan workflows</button>
                    <a class="button button--ghost" href="/dashboard.html">Return to Portfolio</a>
                </div>
            </header>

            <div id="workflowRefreshNotice" aria-live="polite"></div>
            <div id="scanNotice" aria-live="polite"></div>

            <section class="card add-application-card">
                <div class="add-application-card__intro">
                    <div class="section-icon" aria-hidden="true">+</div>
                    <div>
                        <h2>Add an application</h2>
                        <p>Connect a GitHub repository to start monitoring its security posture.</p>
                    </div>
                </div>
            <form id="addRepositoryForm">
                <div class="field">
                    <label for="repositoryUrl">GitHub repository URL</label>
                    <input
                        type="url"
                        id="repositoryUrl"
                        name="url"
                        placeholder="https://github.com/owner/repository"
                        required
                        autocomplete="url"
                    >
                </div>
                <div class="toolbar">
                    <button class="button" type="submit" id="addRepositoryButton">
                        Add application
                    </button>
                </div>
            </form>
            <div id="addRepositoryNotice" aria-live="polite"></div>
            </section>

            <section class="card add-application-card hybrid-create-card">
                <div class="add-application-card__intro">
                    <div class="section-icon" aria-hidden="true">↔</div>
                    <div>
                        <h2>Create a hybrid application</h2>
                        <p>Group a live URL, GitHub repository and Mendix or OutSystems model under one application. Each target keeps its own scan history.</p>
                    </div>
                </div>
                <form id="createHybridApplicationForm">
                    <div class="field">
                        <label for="hybridApplicationName">Application name</label>
                        <input type="text" id="hybridApplicationName" name="name" maxlength="120" required placeholder="Customer platform">
                    </div>
                    <div class="toolbar">
                        <button class="button" type="submit" id="createHybridApplicationButton">Create hybrid application</button>
                    </div>
                </form>
                <div id="createHybridApplicationNotice" aria-live="polite"></div>
            </section>

            ${objectivesCard(settings, data.repositories)}
            ${objectiveRecordsCard(objectiveRecordsData)}

        ${teamsCard(data.repositories)}

        <section class="card">

            <div class="card__head">
                <h2>Applications (${data.repositories.length})</h2>
                <div class="toolbar">
                    <input
                        type="search"
                        id="applicationSearch"
                        placeholder="Search applications"
                        aria-label="Search applications"
                    >
                    ${teamsData.teams.length ? `
                        <select id="teamFilter" aria-label="Filter by team or business unit">
                            ${teamOptions()}
                        </select>` : ""}
                    <a class="button button--ghost" id="portfolioPdf" href="/api/reports/portfolio.pdf">
                        Portfolio PDF
                    </a>
                </div>
            </div>

            <p class="card__subtitle">
                ${scanned.length} of ${data.repositories.length} scanned.
                Daily and manual scanning availability is checked when you add each repository.
            </p>

            <div class="table-wrap">
                <table class="data">
                    <thead>
                        <tr>
                            <th>Application</th>
                            <th>Team</th>
                            <th>Health</th>
                            <th>Maintainability</th>
                            <th>Objectives</th>
                            <th>Findings</th>
                            <th>Last scan</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody id="applicationRows"></tbody>
                </table>
            </div>
            <div class="table-footer">
                <p class="muted" id="applicationsRange" role="status" aria-live="polite"></p>
                <nav id="applicationsPagination" class="pagination" aria-label="Applications pagination"></nav>
            </div>

        </section>
        </div>
    `;

    const rows = document.getElementById("applicationRows");
    const range = document.getElementById("applicationsRange");
    const pagination = document.getElementById("applicationsPagination");
    const search = document.getElementById("applicationSearch");
    const pageSizes = [25, 50, 100];
    let currentPage = 1;
    let pageSize = 25;
    const filter = document.getElementById("teamFilter");
    const pdf = document.getElementById("portfolioPdf");
    const refreshWorkflowsButton = document.getElementById("refreshScanWorkflows");
    const refreshWorkflowsNotice = document.getElementById("workflowRefreshNotice");

    refreshWorkflowsButton.addEventListener("click", () => {
        refreshAllRegisteredWorkflows(refreshWorkflowsButton, refreshWorkflowsNotice);
    });

    const hybridForm = document.getElementById("createHybridApplicationForm");
    hybridForm.addEventListener("submit", async event => {
        event.preventDefault();
        const button = document.getElementById("createHybridApplicationButton");
        const notice = document.getElementById("createHybridApplicationNotice");
        const name = document.getElementById("hybridApplicationName").value.trim();
        button.disabled = true;
        notice.textContent = "";
        try {
            const response = await apiFetch("/api/hybrid-applications", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ name }),
            });
            const result = await readJson(response);
            if (!response.ok) {
                throw new Error(failureMessage(response, result, "Could not create the hybrid application."));
            }
            window.location.href = `/application.html?application=${encodeURIComponent(result.application.id)}`;
        } catch (error) {
            notice.className = "notice notice--error";
            notice.textContent = error.message || "Could not create the hybrid application.";
            button.disabled = false;
        }
    });

    const addForm = document.getElementById("addRepositoryForm");
    addForm.addEventListener("submit", async event => {
        event.preventDefault();
        const input = document.getElementById("repositoryUrl");
        const button = document.getElementById("addRepositoryButton");
        const notice = document.getElementById("addRepositoryNotice");
        const submittedRepository = input.value.trim()
            .replace(/^https:\/\/(?:www\.)?github\.com\//i, "")
            .replace(/\.git\/?$/i, "").replace(/\/$/, "").toLowerCase();
        const previousScanTime = data.repositories.find(
            item => item.name.toLowerCase() === submittedRepository
        )?.latest_scan?.updated_at || "";
        button.disabled = true;
        notice.innerHTML = "";
        try {
            const requestedAt = Date.now();
            const result = await registerRepository(input.value.trim());
            notice.innerHTML = registrationNoticeHtml(result);
            input.value = "";
            const [freshData, freshSettings] = await Promise.all([
                getJson("/api/repositories"),
                getJson("/api/objectives"),
            ]);
            render(freshData, freshSettings);
            const refreshedNotice = document.getElementById("addRepositoryNotice");
            if (refreshedNotice) refreshedNotice.innerHTML = notice.innerHTML;
            if (result.first_scan_started) {
                const outcome = await monitorFirstScan(
                    result.repository, previousScanTime, requestedAt
                );
                if (outcome === "received") {
                    window.location.reload();
                    return;
                }
            }
        } catch (error) {
            notice.innerHTML = `<div class="notice notice--error">${escapeHtml(error.message)}</div>`;
            button.disabled = false;
        }
    });

    const paint = () => {
        const term = search.value.trim().toLowerCase();
        const group = filter ? filter.value : "";

        const matching = data.repositories.filter(
            item => (!term || `${item.name} ${item.display_name || ""}`.toLowerCase().includes(term))
                && inGroup(item, group)
        );
        const pageCount = Math.max(1, Math.ceil(matching.length / pageSize));
        currentPage = Math.min(currentPage, pageCount);
        const first = matching.length ? (currentPage - 1) * pageSize + 1 : 0;
        const last = Math.min(currentPage * pageSize, matching.length);
        const pageItems = matching.slice(first - 1, last);

        pdf.href = group
            ? `/api/reports/portfolio.pdf?${group.startsWith("team:") ? "team" : "unit"}=${encodeURIComponent(group.slice(5))}`
            : "/api/reports/portfolio.pdf";

        range.textContent = matching.length
            ? `Showing ${first}-${last} of ${matching.length} matching applications (${data.repositories.length} total).`
            : `Showing 0 of ${data.repositories.length} applications.`;
        rows.innerHTML = matching.length
            ? pageItems.map(applicationRow).join("")
            : `<tr><td colspan="8" class="empty">${
                data.repositories.length
                    ? "No application matches this search."
                    : "No application scans yet."
            }</td></tr>`;
        pagination.innerHTML = `
            <label for="applicationsPageSize">Rows per page</label>
            <select id="applicationsPageSize" aria-label="Rows per page">
                ${pageSizes.map(size => `<option value="${size}" ${size === pageSize ? "selected" : ""}>${size}</option>`).join("")}
            </select>
            <button class="button button--ghost" type="button" data-page="1" aria-label="First page" ${currentPage === 1 ? "disabled" : ""}>First</button>
            <button class="button button--ghost" type="button" data-page="${currentPage - 1}" aria-label="Previous page" ${currentPage === 1 ? "disabled" : ""}>Previous</button>
            <span aria-live="polite">Page ${currentPage} of ${pageCount}</span>
            <button class="button button--ghost" type="button" data-page="${currentPage + 1}" aria-label="Next page" ${currentPage === pageCount ? "disabled" : ""}>Next</button>
            <button class="button button--ghost" type="button" data-page="${pageCount}" aria-label="Last page" ${currentPage === pageCount ? "disabled" : ""}>Last</button>
        `;
    };

    search.addEventListener("input", () => {
        currentPage = 1;
        paint();
    });
    filter?.addEventListener("change", () => {
        currentPage = 1;
        paint();
    });
    pagination.addEventListener("click", event => {
        const button = event.target.closest("[data-page]");
        if (!button || button.disabled) return;
        currentPage = Number(button.dataset.page);
        paint();
    });
    pagination.addEventListener("change", event => {
        if (event.target.id !== "applicationsPageSize") return;
        pageSize = pageSizes.includes(Number(event.target.value)) ? Number(event.target.value) : 25;
        currentPage = 1;
        paint();
    });

    rows.addEventListener("click", async event => {
        const button = event.target.closest("[data-scan]");

        if (!button) {
            return;
        }

        const notice = document.getElementById("scanNotice");

        button.disabled = true;

        try {
            const repositoryName = button.dataset.scan;
            const requestedAt = Date.now();
            const result = await triggerRepositoryScan(repositoryName);
            const row = button.closest("tr");
            const previousScan = data.repositories.find(item => item.name.toLowerCase() === repositoryName.toLowerCase())?.latest_scan;
            const previousUpdatedAt = previousScan?.updated_at || "";
            const [owner, name] = repositoryName.split("/");
            const statusUrl = `/api/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/scan-status`;
            const workflowStatus = result.workflow_status || {};
            const workflowPath = result.workflow_path || ".github/workflows/secguard.yml";
            const workflowAction = result.workflow_updated
                ? `Updated legacy ${workflowPath} to the current SecGuard action before dispatch.`
                : result.workflow_created
                    ? `Installed ${workflowPath} with the current SecGuard action before dispatch.`
                    : `Checked ${workflowPath} on the repository's default branch; its SecGuard action pin is current.`;
            const verifiedCapabilities = [
                workflowStatus.daily_schedule && "daily schedule",
                workflowStatus.manual_dispatch && "manual dispatch",
                workflowStatus.oidc_upload && "OIDC report upload",
                workflowStatus.default_branch_checkout && "default-branch checkout",
            ].filter(Boolean).join(", ");
            const actionPin = workflowStatus.secguard_action_sha
                ? `Validated action pin: ${workflowStatus.secguard_action_sha}`
                : "";
            notice.innerHTML = `
                <div class="notice notice--info" role="status" aria-live="polite">
                    <strong>Scan requested for ${escapeHtml(repositoryName)}.</strong>
                    <p>${escapeHtml(workflowAction)}</p>
                    <p>Preflight verified: ${escapeHtml(verifiedCapabilities || "workflow requirements")}.</p>
                    ${actionPin ? `<p class="row-meta">${escapeHtml(actionPin)}</p>` : ""}
                    <a href="${escapeHtml(result.actions_url)}" target="_blank" rel="noopener">View workflow</a>
                    <span id="portfolioScanProgress">Waiting for GitHub Actions to create the run…</span>
                </div>
            `;
            if (row) row.classList.add("is-scanning");

            for (let attempt = 0; attempt < 40; attempt += 1) {
                await new Promise(resolve => window.setTimeout(resolve, 15000));
                try {
                    const status = await getJson(statusUrl);
                    const run = status.run;
                    const progress = document.getElementById("portfolioScanProgress");
                    if (!run || !run.created_at || Date.parse(run.created_at) < requestedAt - 60000) {
                        if (progress) progress.textContent = `Waiting for GitHub Actions to create the run… (${attempt + 1}/40)`;
                        continue;
                    }
                    if (progress) progress.textContent = `${run.status}: ${run.completed_steps}/${run.total_steps} steps (${run.progress_percent}%).`;
                    if (run.status === "completed" && run.conclusion !== "success") {
                        const failed = (run.failed_steps || []).join("; ") || run.conclusion || "Workflow failed";
                        notice.innerHTML = `<div class="notice notice--error" role="alert"><strong>Scan ${escapeHtml(run.scan_outcome || "failed")}.</strong><p>${escapeHtml(failed)}</p><a href="${escapeHtml(run.html_url || result.actions_url)}" target="_blank" rel="noopener">View workflow details</a></div>`;
                        button.disabled = false;
                        if (row) row.classList.remove("is-scanning");
                        return;
                    }
                    if (run.status === "completed" && run.conclusion === "success") {
                        const latest = await getJson("/api/repositories");
                        const current = latest.repositories.find(item => item.name.toLowerCase() === repositoryName.toLowerCase())?.latest_scan;
                        if (current?.updated_at && current.updated_at !== previousUpdatedAt) {
                            window.location.reload();
                            return;
                        }
                        if (progress) progress.textContent = "Workflow succeeded; waiting for SecGuard to publish the scan report…";
                    }
                } catch {
                    // Continue polling after temporary network or API failures.
                }
            }
            button.disabled = false;
            if (row) row.classList.remove("is-scanning");
            const progress = document.getElementById("portfolioScanProgress");
            if (progress) progress.textContent = "No new report has arrived yet. Check the workflow run for its current status.";
        } catch (error) {
            button.disabled = false;

            notice.innerHTML = `
                <div class="notice notice--error">
                    ${escapeHtml(error.message)}
                </div>
            `;
        }
    });

    bindObjectivesForm();
    bindObjectiveRecords();

    paint();
}


async function load() {
    const me = await currentUser();

    view = renderShell({
        scope: "portfolio",
        active: "applications",
        period: false,
        breadcrumbs: [
            { text: "Portfolio", href: "/dashboard.html" },
            { text: "My Applications" },
        ],
    });

    if (me.github_enabled && !me.authenticated) {
        view.innerHTML = `
            <section class="card signin">
                <h2>Sign in to see your applications</h2>
                <p class="muted">
                    SecGuard shows scan results only for applications your
                    GitHub account can access.
                </p>
                <p>
                    <a class="button" href="${escapeHtml(signInUrl())}">
                        Sign in with GitHub
                    </a>
                </p>
            </section>
        `;

        return;
    }

    view.innerHTML = '<div class="card empty">Loading applications…</div>';

    try {
        const [data, settings, teams, objectiveRecords] = await Promise.all([
            getJson("/api/repositories"),
            getJson("/api/objectives"),
            getJson("/api/teams").catch(() => ({ teams: [] })),
            getJson("/api/objective-records").catch(() => ({ records: [], applications: [], catalogue: {}, can_edit: false })),
        ]);

        teamsData = teams;
        objectiveRecordsData = objectiveRecords;

        render(data, settings);
    } catch (error) {
        view.innerHTML = `
            <div class="notice notice--error">
                ${escapeHtml(error.message || "Could not load applications.")}
            </div>
        `;
    }
}


load();
