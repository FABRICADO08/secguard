/*
|--------------------------------------------------------------------------
| New scan
|--------------------------------------------------------------------------
| Starts a scan of an application through its GitHub repository's SecGuard
| workflow (Mendix projects in the repository included), plus the
| OutSystems model upload.
*/

const view = renderShell({
    scope: "portfolio",
    active: "scan",
    period: false,
    breadcrumbs: [
        { text: "Portfolio", href: "/dashboard.html" },
        { text: "New Scan" },
    ],
});


view.innerHTML = `
    <header class="page-heading">
        <div>
            <div class="eyebrow">SECURITY ANALYSIS WORKSPACE</div>
            <h1>Start a security scan</h1>
            <p>Choose a connected application and launch an on-demand assessment, or upload an OutSystems model for analysis.</p>
        </div>
        <a class="button button--ghost" href="/manage-systems.html">Manage applications</a>
    </header>

    <section class="card" aria-labelledby="webScanHeading">
        <div class="card__head">
            <h2 id="webScanHeading">Scan a public web application URL</h2>
            <span class="pill">Durable queue</span>
        </div>
        <p class="card__subtitle">Queue a URL discovery scan without holding a web request open. Job status, progress and cancellation are persisted in PostgreSQL and survive worker restarts.</p>
        <div class="field">
            <label for="webScanUrl">Application URL</label>
            <input id="webScanUrl" type="url" inputmode="url" autocomplete="url"
                placeholder="https://www.example.com" maxlength="2048"
                aria-describedby="webScanHelp">
            <p class="field__hint" id="webScanHelp">Only public HTTP(S) targets are accepted. Private networks, credentials in query strings and blocked destinations are rejected.</p>
        </div>
        <div class="toolbar">
            <button class="button" id="queueWebScan" type="button">Queue URL scan</button>
        </div>
        <div id="webScanStatus" class="muted" role="status" aria-live="polite" aria-atomic="true" style="margin-top:12px"></div>
        <div id="webScanProgress" class="notice notice--info" role="status" aria-live="polite" hidden></div>
    </section>

    <section class="card">
        <div class="card__head">
            <h2>GitHub applications</h2>
            <a class="button button--ghost" href="/manage-systems.html">Add an application</a>
        </div>

        <p class="card__subtitle">
            Each application is scanned from its GitHub repository,
            including the Mendix model when the repository holds a Mendix
            project. Scans run daily at 06:00 UTC; start one now from here.
        </p>

        <div id="githubScan"><div class="muted">Loading applications…</div></div>

        <div id="status" class="muted" role="status" aria-live="polite" style="margin-top:12px"></div>

    </section>

    <section class="card">
        <div class="card__head"><h2>Analyze an OutSystems model</h2></div>
        <p class="card__subtitle">
            Export the model as JSON from your OutSystems environment, choose
            the file, then analyze it.
        </p>
        <div class="field">
            <label for="outsystemsModel">Model export (JSON)</label>
            <p class="field__hint" id="outsystemsFileHelp">Choose a valid JSON export from OutSystems. Your file is checked before it is uploaded.</p>
            <div class="file-picker" id="outsystemsFilePicker">
                <input type="file" id="outsystemsModel" accept=".json,application/json"
                    aria-describedby="outsystemsFileHelp outsystemsFileName">
                <label class="button button--ghost" for="outsystemsModel">Choose JSON file</label>
                <button class="button button--ghost" id="clearOutsystemsFile" type="button" disabled>Remove file</button>
                <span class="file-picker__name muted" id="outsystemsFileName" aria-live="polite">No file chosen</span>
            </div>
        </div>
        <button class="button" id="outsystemsButton" type="button" disabled>
            Analyze OutSystems model
        </button>
        <div id="outsystemsStatus" class="muted" role="status"
            aria-live="polite" style="margin-top:10px"></div>
        <div id="outsystemsProgress" class="upload-progress" role="status" aria-live="polite" hidden>
            <span class="upload-progress__bar" aria-hidden="true"></span>
            <span>Uploading and analyzing your model… This may take a moment.</span>
        </div>
    </section>

    <section class="card hidden" id="results"></section>
`;

const githubScan = document.getElementById("githubScan");
const statusBox = document.getElementById("status");
const results = document.getElementById("results");

const outsystemsInput = document.getElementById("outsystemsModel");
const outsystemsButton = document.getElementById("outsystemsButton");
const outsystemsStatusBox = document.getElementById("outsystemsStatus");
const outsystemsClearButton = document.getElementById("clearOutsystemsFile");
const outsystemsProgress = document.getElementById("outsystemsProgress");
const outsystemsCard = outsystemsInput.closest(".card");


function setStatus(box, message, type) {
    box.textContent = message;

    box.className = type ? `notice notice--${type}` : "muted";
}


function clearResults() {
    results.classList.add("hidden");

    results.innerHTML = "";
}


/*
 * Discovery and model analysis render into the same result card, so
 * only one of them may run at a time.
 */
let requestInFlight = false;


function setBusy(busy) {
    requestInFlight = busy;
    outsystemsButton.disabled = busy || !outsystemsInput.dataset.validated;
    outsystemsButton.textContent = busy ? "Analyzing model…" : "Analyze OutSystems model";
    outsystemsProgress.hidden = !busy;
    outsystemsCard.setAttribute("aria-busy", String(busy));
}


function recommendationActionHtml(recommendation, action) {
    if (recommendation.guidance_status === "unavailable" || !action) {
        return `<div class="notice notice--warning">
            Action guidance unavailable:
            ${escapeHtml(recommendation.guidance_unavailable_reason || "No reviewed action is registered for this finding.")}
        </div>`;
    }
    return action
        ? `<p><strong>Recommended action</strong><br>${escapeHtml(action)}</p>`
        : "";
}


function recommendationFixHtml(recommendation) {
    const fix = recommendation.smallest_safe_fix;
    const fixes = recommendation.smallest_safe_fixes || (fix ? [fix] : []);
    if (!fixes.length) {
        const reason = recommendation.smallest_safe_fix_unavailable_reason
            || "No scanner-verified minimum change is available.";
        return `<p class="muted"><strong>Smallest safe fix:</strong> ${escapeHtml(reason)}</p>`;
    }
    const rows = fixes.map(item => `<li>${escapeHtml(item.action)}</li>`).join("");
    const partial = recommendation.smallest_safe_fix_status === "partially-available";
    return `<div><strong>Smallest verified fix${fixes.length > 1 ? "es" : ""}</strong>
        <ul>${rows}</ul>
        ${partial ? '<p class="muted">Verified fixes are available for only some grouped findings.</p>' : ""}
    </div>`;
}


function recommendationVerificationHtml(verification, verificationSteps) {
    const steps = verificationSteps?.length
        ? verificationSteps
        : verification?.step ? [verification] : [];
    if (!steps.length) {
        return "";
    }
    const content = steps.map(step => `
        <div>
            <p>${escapeHtml(step.step)}</p>
            <p class="muted">Expected result: ${escapeHtml(step.expected_result || "The finding is no longer present after re-scan.")}</p>
            <p class="muted">Verification source: ${escapeHtml(step.source || "rule-family checklist")} · ${escapeHtml(step.method || "targeted verification")}</p>
        </div>
    `).join("");
    return `<div><strong>How to verify</strong>${content}</div>`;
}


function recommendationMetaHtml(recommendation) {
    const effort = recommendation.effort;
    const impact = recommendation.impact || {};
    const effortReason = recommendation.effort_unavailable_reason || "";
    const source = recommendation.guidance_source || "not recorded";
    return `<p class="muted">
        Guidance source: ${escapeHtml(source)}
        · Effort: ${escapeHtml(effort?.level || "not estimated")}
        ${effort?.basis ? ` · ${escapeHtml(effort.basis)}` : ""}
        ${effortReason ? ` · ${escapeHtml(effortReason)}` : ""}
        · Impact: ${escapeHtml(impact.business_impact || impact.severity || "not assessed")}
        · Risk score: ${Number(impact.risk_score || 0)}/100
    </p>`;
}


function recommendationScopeHtml(recommendation) {
    const scope = (recommendation.affected_scope || []).map(item =>
        Object.entries(item || {})
            .map(([key, value]) => `${escapeHtml(key)}: ${escapeHtml(value)}`)
            .join(" · ")
    ).filter(Boolean);
    return scope.length
        ? `<p class="muted"><strong>Affected scope:</strong> ${scope.join(" | ")}</p>`
        : "";
}


function recommendationPriorityHtml(recommendation) {
    const reasons = (recommendation.priority_reasons || []).map(reason =>
        `<li>${escapeHtml(reason)}</li>`
    ).join("");
    const factors = recommendation.priority_factors || {};
    const exposure = factors.exposure || {};
    const criticality = factors.asset_criticality || {};
    const details = [
        `Base risk score: ${Number(factors.risk_score || 0)}/100`,
        `Severity: ${factors.severity || "unknown"}`,
        `Confidence: ${factors.confidence || "unknown"}`,
        `Exposure bonus: +${Number(exposure.bonus || 0)}`,
        `Asset criticality: ${criticality.value || "not supplied"} (+${Number(criticality.bonus || 0)})`,
        `Reviewed remediation: ${factors.remediation_available ? "available" : "unavailable"} (+${Number(factors.remediation_bonus || 0)})`,
        `Final priority score: ${Number(recommendation.priority_score || 0)}/100`,
    ].map(value => `<li>${escapeHtml(value)}</li>`).join("");
    return `<details><summary>Why this priority?</summary>
        <ul>${reasons}</ul><strong>Scoring factors</strong><ul>${details}</ul>
    </details>`;
}


function recommendationLinksHtml(recommendation) {
    const links = (recommendation.guidance_links || []).map(link => `
        <a href="${escapeHtml(link.url)}" target="_blank" rel="noopener noreferrer">
            ${escapeHtml(link.label || link.url)}
        </a>
    `).join(" · ");
    return links ? `<p class="muted"><strong>References:</strong> ${links}</p>` : "";
}


function recommendationCard(recommendation) {
    const action = recommendation.action || recommendation.recommendation || "";
    const priority = recommendation.priority || "P3";
    const label = recommendation.priority_label || "Low";
    const verification = recommendation.verification_step || {};
    return `
        <article class="card recommendation-card">
            <div class="card__head">
                <div>
                    <strong>${escapeHtml(recommendation.rule_id || "Finding")}</strong>
                    <p class="muted">${escapeHtml(recommendation.title || "")}</p>
                </div>
                <span class="pill">${escapeHtml(priority)} · ${escapeHtml(label)} · ${Number(recommendation.priority_score || 0)}/100</span>
            </div>
            <p class="muted">
                ${escapeHtml(recommendation.severity || "unknown")} severity ·
                ${Number(recommendation.finding_count || 1)} finding(s)
            </p>
            ${recommendationActionHtml(recommendation, action)}
            ${recommendationFixHtml(recommendation)}
            ${recommendationVerificationHtml(verification, recommendation.verification_steps)}
            ${recommendationMetaHtml(recommendation)}
            ${recommendationScopeHtml(recommendation)}
            ${recommendationPriorityHtml(recommendation)}
            ${recommendationLinksHtml(recommendation)}
        </article>
    `;
}


function showResults(data) {
    const application = data.application;

    if (!application) {
        throw new Error(
            "The server returned an invalid application response."
        );
    }

    rememberApplication(application.id);

    const security = application.security || {};

    const surface = application.attack_surface || {};

    const counts = security.severity_counts || {};

    results.classList.remove("hidden");

    results.innerHTML = `
        <div class="card__head">
            <h2>${escapeHtml(application.name)}</h2>
            <div class="toolbar">
                <span class="pill">
                    ${escapeHtml(platformLabel(application.platform))}
                </span>
                <a class="button" href="/system-security.html?application=${
                    encodeURIComponent(application.id || "")
                }">Open security view</a>
            </div>
        </div>

        <div class="kpi">
            <div>
                <div class="kpi__value">
                    ${escapeHtml(security.risk_score ?? 0)}
                </div>
                <div class="kpi__label">
                    Risk score (${escapeHtml(security.risk_grade || "-")})
                </div>
            </div>
            <div>
                <div class="kpi__value">
                    ${escapeHtml(
                        security.total_findings ??
                        (security.findings || []).length
                    )}
                </div>
                <div class="kpi__label">Findings</div>
            </div>
            <div>
                <div class="kpi__value">
                    ${escapeHtml(security.rules_evaluated ?? 0)}
                </div>
                <div class="kpi__label">Rules evaluated</div>
            </div>
            <div>
                <div class="kpi__value">
                    ${escapeHtml(application.status_code ?? "-")}
                </div>
                <div class="kpi__label">HTTP status</div>
            </div>
            <div>
                <div class="kpi__value">
                    ${escapeHtml((surface.pages || []).length)}
                </div>
                <div class="kpi__label">Pages</div>
            </div>
        </div>

        <div style="margin-top:14px">
            ${severityBar(counts)}
            ${severityLegend(counts)}
        </div>

        ${(security.findings || []).length
            ? `<div class="table-wrap" style="margin-top:16px">
                    <table class="data">
                        <thead>
                            <tr>
                                <th>Finding</th>
                                <th>Risk</th>
                                <th>Location</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${sortFindings(security.findings)
                                .slice(0, 10)
                                .map(
                                    finding => `
                                        <tr class="row-${escapeHtml(
                                            finding.severity
                                        )}">
                                            <td data-label="Finding">
                                                <a
                                                    class="row-title"
                                                    href="/finding-detail.html?application=${
                                                        encodeURIComponent(
                                                            application.id ||
                                                            ""
                                                        )
                                                    }&finding=${
                                                        encodeURIComponent(
                                                            finding.id || ""
                                                        )
                                                    }"
                                                >${escapeHtml(
                                                    finding.title
                                                )}</a>
                                                <div class="row-meta">
                                                    ${escapeHtml(
                                                        finding.rule_id
                                                    )}
                                                </div>
                                            </td>
                                            <td data-label="Risk">
                                                ${riskChip(finding)}
                                            </td>
                                            <td data-label="Location">
                                                <span class="mono">
                                                    ${escapeHtml(
                                                        finding.location || "-"
                                                    )}
                                                </span>
                                            </td>
                                        </tr>
                                    `
                                )
                                .join("")}
                        </tbody>
                    </table>
                </div>`
            : `<p class="muted" style="margin-top:16px">
                    No security findings were raised by the
                    ${escapeHtml(security.rules_evaluated ?? 0)} rules that
                    were evaluated.
                </p>`}

        ${(security.recommendations || []).length
            ? `<div style="margin-top:16px">
                    <h2 class="card__title" style="text-align:left">
                        Recommendations
                    </h2>
                    ${security.recommendations
                        .map(recommendationCard)
                        .join("")}
                </div>`
            : ""}
    `;
}


function scannableOptions(repositories) {
    const scannable = repositories
        .filter(item => item.can_trigger)
        .map(item => ({
            name: item.name,
            label: item.display_name || systemName(item.name),
        }));

    const uses = {};

    scannable.forEach(item => {
        uses[item.label] = (uses[item.label] || 0) + 1;
    });

    return scannable
        .map(item => {
            const label = uses[item.label] > 1
                ? `${item.label} (${item.name})`
                : item.label;

            return `<option value="${escapeHtml(item.name)}">${escapeHtml(label)}</option>`;
        })
        .join("");
}


function renderGithubScan(me, data) {
    if (!me.github_enabled) {
        githubScan.innerHTML = `
            <div class="notice notice--warning">
                GitHub sign-in is not configured on this server, so scans
                start from each repository's SecGuard workflow on GitHub.
            </div>
        `;

        return;
    }

    if (!me.authenticated) {
        githubScan.innerHTML = `
            <p>
                <a class="button" href="${escapeHtml(signInUrl())}">
                    Sign in with GitHub
                </a>
            </p>
        `;

        return;
    }

    const options = scannableOptions(data.repositories);

    if (!options) {
        githubScan.innerHTML = `
            <div class="notice notice--warning">
                None of your applications can be scanned from your account.
                Starting a scan needs write access to the application's
                GitHub repository.
            </div>
        `;

        return;
    }

    githubScan.innerHTML = `
        <div class="field">
            <label for="applicationSelect">Application</label>
            <select id="applicationSelect">${options}</select>
        </div>
        <div class="toolbar" style="margin-top:14px">
            <button class="button" id="scanButton" type="button">
                Run scan
            </button>
        </div>
    `;

    document
        .getElementById("scanButton")
        .addEventListener("click", startRepositoryScan);
}


async function loadGithubScan() {
    const me = await currentUser();

    if (!me.unavailable && (!me.github_enabled || !me.authenticated)) {
        renderGithubScan(me, { repositories: [] });

        return;
    }

    try {
        const data = await getJson("/api/repositories");

        renderGithubScan(
            me.unavailable
                ? { github_enabled: data.github_enabled, authenticated: true }
                : me,
            data
        );
        return data;
    } catch (error) {
        githubScan.innerHTML = "";

        setStatus(
            statusBox,
            error.message || "Could not load applications.",
            "error"
        );
        return null;
    }
}


async function repositoryScanStatus(fullName) {
    const [owner, name] = String(fullName).split("/");
    const response = await apiFetch(
        `/api/repositories/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/scan-status`
    );
    const data = await readJson(response);
    if (!response.ok || !data.success) {
        throw new Error(data.error || "Could not read scan progress.");
    }
    return data.run;
}


async function waitForRepositoryScan(fullName, previousRunId, dispatchTime, onProgress) {
    const deadline = Date.now() + 15 * 60 * 1000;
    let run = null;
    while (Date.now() < deadline) {
        run = await repositoryScanStatus(fullName);
        const createdAt = Date.parse((run || {}).created_at || "");
        const isNewDispatch = run
            && run.event === "workflow_dispatch"
            && run.id !== previousRunId
            && (!Number.isFinite(createdAt) || createdAt >= dispatchTime - 120000);
        if (isNewDispatch) {
            break;
        }
        await new Promise(resolve => setTimeout(resolve, 5000));
    }
    if (!run || run.id === previousRunId || run.event !== "workflow_dispatch") {
        throw new Error("GitHub accepted the scan request, but no new workflow run appeared. Check the repository Actions page.");
    }

    const runId = run.id;
    while (run.status !== "completed" && Date.now() < deadline) {
        onProgress(run);
        await new Promise(resolve => setTimeout(resolve, 10000));
        run = await repositoryScanStatus(fullName);
        if (!run || run.id !== runId) {
            throw new Error("The scan run could not be tracked to completion. Open the repository Actions page.");
        }
    }
    if (run.status !== "completed") {
        throw new Error("The scan is still running after 15 minutes. Open the repository Actions page to inspect progress.");
    }
    if (run.conclusion !== "success") {
        const failed = (run.failed_steps || []).join(", ");
        throw new Error(
            `GitHub scan finished with ${run.conclusion || "an unknown result"}.`
            + (failed ? ` Failed steps: ${failed}.` : "")
            + " The report was not confirmed as saved; inspect the Actions run."
        );
    }
    return run;
}


async function startRepositoryScan() {
    const select = document.getElementById("applicationSelect");
    const button = document.getElementById("scanButton");

    const label = select.options[select.selectedIndex].textContent;

    button.disabled = true;

    clearResults();

    setStatus(statusBox, `Starting a scan of ${label}...`);
    let workflowUrl = "";

    try {
        const fullName = select.value;
        const [beforePortfolio, previousRun] = await Promise.all([
            getJson("/api/repositories").catch(() => null),
            repositoryScanStatus(fullName).catch(() => null),
        ]);
        const previousRepository = (beforePortfolio?.repositories || []).find(
            item => String(item.name || "").toLowerCase() === fullName.toLowerCase()
        );
        const previousUpdatedAt = previousRepository?.latest_scan?.updated_at || "";
        const previousRunId = previousRun?.id ?? null;
        const dispatchTime = Date.now();
        const result = await triggerRepositoryScan(fullName);
        workflowUrl = result.actions_url || "";

        setStatus(statusBox, `Scan started for ${label}. Waiting for GitHub Actions...`, "success");
        const run = await waitForRepositoryScan(fullName, previousRunId, dispatchTime, current => {
            setStatus(
                statusBox,
                `Scan running for ${label}: ${Number(current.progress_percent || 0)}% of workflow steps completed.`,
                "success"
            );
        });
        workflowUrl = run.html_url || workflowUrl;
        const refreshed = await 
const webScanUrl = document.getElementById("webScanUrl");
const queueWebScanButton = document.getElementById("queueWebScan");
const webScanStatus = document.getElementById("webScanStatus");
const webScanProgress = document.getElementById("webScanProgress");
let activeWebScanId = null;
let webScanPollToken = 0;
const WEB_SCAN_JOB_KEY = "secguardActiveWebScanJob";

function webScanMessage(message, kind = "") {
    webScanStatus.className = kind ? `notice notice--${kind}` : "muted";
    webScanStatus.textContent = message;
}

function webScanProgressMessage(job) {
    const progress = job.progress || {};
    const stage = String(progress.stage || job.status || "queued").replaceAll("_", " ");
    const count = Number.isInteger(progress.completed) && Number.isInteger(progress.total)
        ? ` · ${progress.completed}/${progress.total}`
        : "";
    return `Job ${job.id}: ${stage}${count}. Attempt ${job.attempts}/${job.max_attempts}.`;
}

function renderWebScanJob(job) {
    webScanProgress.hidden = false;
    webScanProgress.textContent = webScanProgressMessage(job);
    if (job.status === "completed" || job.status === "partial") {
        const applicationId = job.result?.application_id;
        webScanProgress.textContent = job.status === "partial"
            ? "Scan finished with coverage gaps. Review the application coverage report before treating the result as complete."
            : "Scan completed. The report has been saved.";
        if (applicationId) {
            const link = document.createElement("a");
            link.href = `/application.html?application=${encodeURIComponent(applicationId)}`;
            link.textContent = " Open scan results";
            webScanProgress.append(link);
        }
        activeWebScanId = null;
        removeStoredValue(WEB_SCAN_JOB_KEY);
        queueWebScanButton.disabled = false;
        return true;
    }
    if (["failed", "cancelled"].includes(job.status)) {
        webScanProgress.textContent = job.status === "cancelled"
            ? "Scan cancelled."
            : `Scan failed (${job.error_code || job.result?.error_code || "unknown_error"}). You can queue another attempt.`;
        activeWebScanId = null;
        removeStoredValue(WEB_SCAN_JOB_KEY);
        queueWebScanButton.disabled = false;
        return true;
    }
    if (job.status === "cancel_requested") {
        webScanProgress.textContent += " Cancellation requested; waiting for the worker to stop safely.";
    } else if (["queued", "running", "retry_wait"].includes(job.status)) {
        const cancel = document.createElement("button");
        cancel.type = "button";
        cancel.className = "button button--ghost";
        cancel.textContent = "Cancel scan";
        cancel.addEventListener("click", () => cancelWebScan(job.id, cancel));
        webScanProgress.append(document.createTextNode(" "));
        webScanProgress.append(cancel);
    }
    return false;
}

async function cancelWebScan(jobId, button) {
    button.disabled = true;
    try {
        const response = await apiFetch("/api/jobs/" + encodeURIComponent(jobId) + "/cancel", { method: "POST" });
        const data = await readJson(response);
        if (!response.ok || !data.success) throw new Error(failureMessage(response, data, "Could not cancel this scan."));
        renderWebScanJob(data.job);
        webScanMessage("Cancellation request recorded.", "success");
    } catch (error) {
        button.disabled = false;
        webScanMessage(error.message || "Could not cancel this scan.", "error");
    }
}
async function pollWebScan(jobId, token) {
    while (activeWebScanId === jobId && token === webScanPollToken) {
        try {
            const response = await getJson(`/api/jobs/${encodeURIComponent(jobId)}`);
            const job = response.job;
            if (renderWebScanJob(job)) return;
        } catch (error) {
            webScanMessage(error.message || "Could not refresh scan status.", "warning");
        }
        await new Promise(resolve => window.setTimeout(resolve, 3000));
    }
}

async function queueWebScan() {
    const url = webScanUrl.value.trim();
    if (!url) {
        webScanMessage("Enter a public application URL first.", "error");
        webScanUrl.focus();
        return;
    }
    queueWebScanButton.disabled = true;
    webScanProgress.hidden = true;
    webScanProgress.replaceChildren();
    webScanMessage("Submitting the scan to the durable queue…");
    try {
        const response = await apiFetch("/api/jobs/url-scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Idempotency-Key": crypto.randomUUID(),
            },
            body: JSON.stringify({ url }),
        });
        const data = await readJson(response);
        if (!response.ok || !data.success) {
            throw new Error(failureMessage(response, data, "Could not queue the scan."));
        }
        const job = data.job;
        activeWebScanId = job.id;
        storeValue(WEB_SCAN_JOB_KEY, job.id);
        webScanPollToken += 1;
        const token = webScanPollToken;
        webScanMessage("Scan accepted and persisted. You can leave this page; the job remains in the queue.", "success");
        renderWebScanJob(job);
        if (activeWebScanId) void pollWebScan(job.id, token);
    } catch (error) {
        queueWebScanButton.disabled = false;
        webScanMessage(error.message || "Could not queue the scan.", "error");
    }
}

const savedWebScanId = storedValue(WEB_SCAN_JOB_KEY);
if (savedWebScanId) {
    activeWebScanId = savedWebScanId;
    queueWebScanButton.disabled = true;
    webScanMessage("Restoring your previously queued scan…");
    getJson("/api/jobs/" + encodeURIComponent(savedWebScanId))
        .then(data => {
            if (renderWebScanJob(data.job)) return;
            webScanPollToken += 1;
            void pollWebScan(savedWebScanId, webScanPollToken);
        })
        .catch(() => {
            removeStoredValue(WEB_SCAN_JOB_KEY);
            activeWebScanId = null;
            queueWebScanButton.disabled = false;
            webScanMessage("The previous job is no longer available. You can queue a new scan.", "warning");
        });
}

queueWebScanButton.addEventListener("click", queueWebScan);
webScanUrl.addEventListener("keydown", event => {
    if (event.key === "Enter") queueWebScan();
});

loadGithubScan();
        const updatedRepository = (refreshed?.repositories || []).find(
            item => String(item.name || "").toLowerCase() === fullName.toLowerCase()
        );
        const latestScan = updatedRepository?.latest_scan;
        const previousTime = Date.parse(previousUpdatedAt || "");
        const latestTime = Date.parse((latestScan || {}).updated_at || "");
        const reportCommit = latestScan?.scan?.provenance?.commit || "";
        const commitMismatch = Boolean(run.head_sha && reportCommit && run.head_sha !== reportCommit);
        if (
            !latestScan
            || (Number.isFinite(previousTime) && (!Number.isFinite(latestTime) || latestTime <= previousTime))
            || commitMismatch
        ) {
            throw new Error("The workflow completed, but SecGuard did not receive a newer report for this application. Check the report-upload step and GitHub OIDC trust.");
        }

        statusBox.className = "notice notice--success";
        statusBox.innerHTML = `
            <strong>Scan completed and report received.</strong>
            The latest findings and health data for ${escapeHtml(label)} have been refreshed in Manage systems.
            <a href="${escapeHtml(run.html_url || result.actions_url || "")}" target="_blank" rel="noopener">View workflow run</a>
        `;
    } catch (error) {
        if (workflowUrl) {
            statusBox.className = "notice notice--error";
            statusBox.innerHTML = `
                ${escapeHtml(error.message || "The scan did not complete successfully.")}
                <a href="${escapeHtml(workflowUrl)}" target="_blank" rel="noopener">Open GitHub Actions</a>
            `;
        } else {
            setStatus(
                statusBox,
                error.message || "Could not start the scan.",
                "error"
            );
        }
    } finally {
        button.disabled = false;
    }
}


async function analyzePlatformModel(platform, endpoint, input, box) {
    if (requestInFlight) {
        return;
    }

    clearResults();

    const file = (input.files || [])[0];

    if (!file) {
        setStatus(
            box,
            `Select a ${platform} model JSON file first.`,
            "error"
        );

        return;
    }

    setStatus(box, `Analyzing ${platform} model...`);

    setBusy(true);

    try {
        const form = new FormData();

        form.append("model", file);

        const response = await apiFetch(endpoint, {
            method: "POST",
            body: form,
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(
                data.error || `${platform} model analysis failed.`
            );
        }

        showResults(data);

        setStatus(
            box,
            `${platform} model analyzed. Application ID: ${
                data.application_id || "unknown"
            }`,
            "success"
        );
    } catch (error) {
        console.error(`${platform} analysis error:`, error);

        setStatus(
            box,
            error.message || `${platform} model analysis failed.`,
            "error"
        );
    } finally {
        setBusy(false);
    }
}


async function validateOutsystemsFile(file) {
    delete outsystemsInput.dataset.validated;
    outsystemsButton.disabled = true;
    outsystemsClearButton.disabled = !file;
    setStatus(outsystemsStatusBox, "");

    if (!file) {
        document.getElementById("outsystemsFileName").textContent = "No file chosen";
        return;
    }

    document.getElementById("outsystemsFileName").textContent =
        `${file.name} · ${Math.max(1, Math.round(file.size / 1024))} KB`;

    if (!file.name.toLowerCase().endsWith(".json")) {
        setStatus(outsystemsStatusBox, "Choose a .json model export. Other file types are not supported.", "error");
        return;
    }

    setStatus(outsystemsStatusBox, "Checking JSON file…");
    try {
        const parsed = JSON.parse(await file.text());
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw new Error("The JSON root must be an object.");
        }
        outsystemsInput.dataset.validated = "true";
        outsystemsButton.disabled = requestInFlight;
        setStatus(outsystemsStatusBox, "JSON file looks valid and is ready to analyze.", "success");
    } catch (error) {
        setStatus(outsystemsStatusBox, `This file is not a valid OutSystems JSON export: ${error.message}`, "error");
    }
}

outsystemsInput.addEventListener("change", () => {
    validateOutsystemsFile((outsystemsInput.files || [])[0]);
});

outsystemsClearButton.addEventListener("click", () => {
    outsystemsInput.value = "";
    validateOutsystemsFile(null);
    outsystemsInput.focus();
});


outsystemsButton.addEventListener("click", () =>
    analyzePlatformModel(
        "OutSystems",
        "/api/outsystems/analyze",
        outsystemsInput,
        outsystemsStatusBox
    )
);


loadGithubScan();
