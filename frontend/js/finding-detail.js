/*
|--------------------------------------------------------------------------
| Finding detail
|--------------------------------------------------------------------------
*/

const applicationId = currentApplicationId();

const findingId = queryParameter("finding") || "";

const view = renderFindingPage(applicationId, [
    {
        text: "Findings",
        href: `/findings.html?application=${encodeURIComponent(applicationId)}`,
    },
    { text: "Finding" },
]);


function references(finding) {
    const links = finding.references || [];

    if (!links.length) {
        return '<span class="muted">None recorded.</span>';
    }

    // References come from scanned data: only https links become clickable, so a
    // `javascript:` URL in a report or advisory is shown as text and never run.
    return links
        .map(reference => {
            const href = safeLink(reference);

            return href
                ? `<div><a href="${escapeHtml(href)}" rel="noreferrer noopener" target="_blank">${escapeHtml(reference)}</a></div>`
                : `<div>${escapeHtml(reference)}</div>`;
        })
        .join("");
}


function historyValue(field, value) {
    if (!value) {
        return "-";
    }
    return field === "status" ? WORKFLOW_STATUSES[value] || value : value;
}


function historyMarkup(history) {
    if (!history.length) {
        return '<p class="muted">No changes recorded yet.</p>';
    }

    return `<ul class="audit">${history
        .slice()
        .reverse()
        .map(entry => `
            <li>
                <strong>${escapeHtml(entry.by)}</strong>
                <span class="muted">${escapeHtml(formatDateTime(entry.at))}</span>
                <div>${Object.entries(entry.changes || {})
                    .map(([field, change]) => `${escapeHtml(titleCase(field))}: ${
                        escapeHtml(historyValue(field, change.from))} → ${
                        escapeHtml(historyValue(field, change.to))}`)
                    .join("<br>")}</div>
            </li>
        `)
        .join("")}</ul>`;
}


const TICKET_LABELS = {
    github: "GitHub issue",
    jira: "Jira issue",
    azure: "Azure DevOps work item",
};

const TICKET_STATES = { open: "Open", done: "Closed as done", wont_fix: "Closed as not planned" };

let ticketSettings = null;


function safeLink(url) {
    return /^https:\/\//i.test(url || "") ? url : "";
}


function ticketMarkup(ticket, canEdit) {
    if (ticket) {
        const name = `${TICKET_LABELS[ticket.provider] || "Ticket"} ${ticket.id}`;
        const link = safeLink(ticket.url);
        return `
            <p class="ticket-line">
                Ticket: ${link
                    ? `<a href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">${escapeHtml(name)}</a>`
                    : escapeHtml(name)}
                · ${escapeHtml(TICKET_STATES[ticket.state] || ticket.state || "")}
                ${canEdit && ticketSettings?.configured
                    ? '<button class="button button--ghost" id="syncTicket" type="button">Sync now</button>'
                    : ""}
                <span id="ticketMessage" role="status"></span>
            </p>`;
    }
    if (canEdit && ticketSettings?.configured) {
        return `
            <p class="ticket-line">
                <button class="button button--ghost" id="openTicket" type="button">
                    Open ${escapeHtml(ticketSettings.label)}
                </button>
                <span id="ticketMessage" role="status"></span>
            </p>`;
    }
    return "";
}


function workflowCard(finding, canEdit) {
    const workflow = finding.workflow || {};
    const lifecycle = workflow.lifecycle || {};
    const disabled = canEdit ? "" : "disabled";
    const options = Object.entries(WORKFLOW_STATUSES)
        .map(([value, label]) => `<option value="${value}" ${
            value === workflow.status ? "selected" : ""}>${escapeHtml(label)}</option>`)
        .join("");

    return `
        <section class="card">
            <div class="card__head"><h2>Remediation</h2>${workflowChip(finding)}</div>
            <form id="workflowForm" class="workflow-form">
                <div class="field">
                    <label for="workflowStatus">Status</label>
                    <select id="workflowStatus" name="status" ${disabled}>${options}</select>
                </div>
                <div class="field">
                    <label for="workflowOwner">Owner</label>
                    <input id="workflowOwner" name="owner" type="text" maxlength="100"
                        value="${escapeHtml(workflow.owner || "")}" ${disabled}>
                </div>
                <div class="field">
                    <label for="workflowDue">Due date</label>
                    <input id="workflowDue" name="due_date" type="date"
                        value="${escapeHtml(workflow.due_date || "")}" ${disabled}>
                </div>
                <div class="field workflow-form__reason">
                    <label for="workflowReason">Reason</label>
                    <textarea id="workflowReason" name="reason" maxlength="500" rows="2"
                        ${disabled}>${escapeHtml(workflow.reason || "")}</textarea>
                </div>
                <div class="field">
                    <label for="workflowReviewDate">Accepted-risk review date</label>
                    <input id="workflowReviewDate" name="review_date" type="date"
                        value="${escapeHtml(workflow.review_date || "")}" ${disabled}>
                    <small class="muted">Accepted risks are reviewed within 90 days by default. Set an earlier review date when needed.</small>
                </div>
                <div>
                    ${canEdit
                        ? '<button class="button" type="submit">Save</button>'
                        : '<span class="muted">You need write access to change this.</span>'}
                    <span id="workflowMessage" role="status"></span>
                </div>
            </form>
            <p class="muted">Deadline by severity: ${
                escapeHtml(formatDate(workflow.sla_due_date) || "none")}</p>
            ${workflow.review_overdue ? '<p class="notice notice--warning">Accepted-risk review is overdue. Reassess the disposition or renew its review date.</p>' : ""}
            <div class="card__head"><h2>Finding lifecycle</h2></div>
            <dl class="pairs">
                <dt>Lifecycle status</dt><dd>${escapeHtml(titleCase(lifecycle.status || "untracked"))}</dd>
                <dt>First seen</dt><dd>${escapeHtml(formatDateTime(lifecycle.first_seen) || "-")}</dd>
                <dt>Last seen</dt><dd>${escapeHtml(formatDateTime(lifecycle.last_seen) || "-")}</dd>
                <dt>Resolved at</dt><dd>${escapeHtml(formatDateTime(lifecycle.resolved_at) || "-")}</dd>
                <dt>Observed scans</dt><dd>${escapeHtml(lifecycle.scan_count ?? 0)}</dd>
            </dl>
            ${lifecycleHistoryMarkup(lifecycle.history || [])}
            ${ticketMarkup(workflow.ticket, canEdit)}
            <div class="card__head"><h2>Disposition history</h2></div>
            ${historyMarkup(workflow.history || [])}
        </section>
    `;
}


function lifecycleHistoryMarkup(history) {
    if (!history.length) {
        return '<p class="muted">No scan lifecycle events recorded yet.</p>';
    }
    return `<ul class="audit">${history.slice().reverse().map(entry => `
        <li>
            <strong>${escapeHtml(titleCase(entry.event || "event"))}</strong>
            <span class="muted">${escapeHtml(formatDateTime(entry.at))}</span>
            <div>${escapeHtml(entry.from ? titleCase(entry.from) + " → " + titleCase(entry.to) : "")}</div>
            ${entry.previous_sha256 ? '<div class="muted">Evidence changed (SHA-256 fingerprints recorded).</div>' : ""}
        </li>
    `).join("")}</ul>`;
}


function workflowChange(form) {
    const change = Object.fromEntries(new FormData(form));
    for (const field of ["due_date", "review_date"]) {
        if (change[field] === form.elements[field].defaultValue) {
            delete change[field];
        }
    }
    return change;
}


function wireWorkflow(finding) {
    const form = document.getElementById("workflowForm");

    form.addEventListener("submit", async event => {
        event.preventDefault();
        const message = document.getElementById("workflowMessage");
        const outcome = await runGuarded(form.querySelector("[type=submit]"), message, async () => {
            const response = await apiFetch(
                `/api/applications/${encodeURIComponent(applicationId)}/findings/${
                    encodeURIComponent(findingId)}/workflow`,
                {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(workflowChange(form)),
                }
            );

            return { response, data: await readJson(response) };
        });

        if (!outcome) {
            return;
        }

        const { response, data } = outcome;

        if (!response.ok) {
            message.className = "notice notice--error";
            message.textContent = failureMessage(response, data, "Could not save the change.");
            return;
        }

        render({ ...finding, workflow: data.workflow }, true);
        const saved = document.getElementById("workflowMessage");
        if (data.ticket_error) {
            saved.className = "notice notice--warning";
            saved.textContent = `Saved, but ${data.ticket_error}`;
        } else {
            saved.textContent = "Saved.";
        }
    });
}


async function ticketAction(url, message, button) {
    message.className = "muted";
    message.textContent = "Working…";

    const outcome = await runGuarded(button, message, async () => {
        const response = await apiFetch(url, { method: "POST" });

        return { response, data: await readJson(response) };
    });

    if (!outcome) {
        return null;
    }

    if (!outcome.response.ok) {
        message.className = "notice notice--error";
        message.textContent = failureMessage(outcome.response, outcome.data, "The ticket could not be updated.");
        return null;
    }

    return outcome.data;
}


function wireTicket(finding) {
    const base = `/api/applications/${encodeURIComponent(applicationId)}`;

    const openButton = document.getElementById("openTicket");
    const syncButton = document.getElementById("syncTicket");
    const message = document.getElementById("ticketMessage");

    openButton?.addEventListener("click", async () => {
        const data = await ticketAction(
            `${base}/findings/${encodeURIComponent(findingId)}/ticket`,
            message,
            openButton
        );
        if (data) {
            render({ ...finding, workflow: data.workflow }, true);
        }
    });

    syncButton?.addEventListener("click", async () => {
        const data = await ticketAction(`${base}/tickets/sync`, message, syncButton);
        if (data) {
            await load();
        }
    });
}


function render(finding, canEdit) {
    view.innerHTML = `
        <section class="card">

            <div class="card__head">
                <h2>${escapeHtml(finding.title)}</h2>
                ${riskChip(finding)}
            </div>

            <dl class="pairs">

                <dt>Rule</dt>
                <dd class="mono">${escapeHtml(finding.rule_id)}</dd>

                <dt>Severity</dt>
                <dd>${escapeHtml(titleCase(finding.severity))}</dd>

                <dt>Risk score</dt>
                <dd>${escapeHtml((finding.risk || {}).score ?? 0)} / 100</dd>

                <dt>Confidence</dt>
                <dd>${escapeHtml(titleCase(finding.confidence))}</dd>

                <dt>Category</dt>
                <dd>${escapeHtml(titleCase(finding.category))}</dd>

                <dt>Platform</dt>
                <dd>${escapeHtml(platformLabel(finding.platform))}</dd>

                <dt>Location</dt>
                <dd class="mono">${escapeHtml(finding.location || "-")}</dd>

                <dt>Detected</dt>
                <dd>${escapeHtml(formatDateTime(finding.detected_at))}
                    (${escapeHtml(findingAge(finding.detected_at))})</dd>

                <dt>CWE</dt>
                <dd>${escapeHtml(finding.cwe || "-")}</dd>

                <dt>OWASP</dt>
                <dd>${escapeHtml(finding.owasp || "-")}</dd>

            </dl>

        </section>

        <div class="grid-two">

            <section class="card">
                <div class="card__head"><h2>Description</h2></div>
                <p>${escapeHtml(finding.description || "-")}</p>
            </section>

            <section class="card">
                <div class="card__head">
                    <h2>Remediation guidance</h2>
                    <span class="pill">${escapeHtml(finding.remediation?.priority || "Unprioritized")}</span>
                </div>
                ${finding.remediation?.action
                    ? `<p><strong>Action:</strong> ${escapeHtml(finding.remediation.action)}</p>`
                    : `<p class="notice notice--warning">${escapeHtml(finding.remediation?.guidance_reason || "No rule-specific remediation action is registered. Review the evidence manually.")}</p>`}
                ${finding.remediation?.rationale
                    ? `<p><strong>Why:</strong> ${escapeHtml(finding.remediation.rationale)}</p>`
                    : ""}
                <dl class="pairs">
                    <dt>Impact</dt><dd>${escapeHtml(finding.remediation?.impact?.level || finding.severity || "-")}</dd>
                    <dt>Effort</dt><dd>${escapeHtml(finding.remediation?.effort?.level || "not-estimated")}</dd>
                    <dt>Priority score</dt><dd>${escapeHtml(finding.remediation?.priority_score ?? "-")}</dd>
                    <dt>Guidance basis</dt><dd>${escapeHtml(finding.remediation?.guidance_basis || "unavailable")}</dd>
                    <dt>Affected locations</dt><dd>${escapeHtml(finding.remediation?.affected_scope?.count ?? 1)}</dd>
                </dl>
                <div class="card__head" style="margin-top:14px"><h3>How to verify</h3></div>
                ${(finding.remediation?.verification?.steps || []).length
                    ? `<ol>${finding.remediation.verification.steps.map(step => `<li>${escapeHtml(step)}</li>`).join("")}</ol>`
                    : '<p class="muted">Manual verification is required; no rule-specific procedure is registered.</p>'}
                ${finding.remediation?.limitations?.length
                    ? `<p class="muted">${escapeHtml(finding.remediation.limitations.join(" "))}</p>`
                    : ""}
                <div class="card__head" style="margin-top:14px"><h3>References</h3></div>
                ${references(finding)}
            </section>

        </div>

        ${workflowCard(finding, canEdit)}

        <section class="card">
            <div class="card__head"><h2>Evidence</h2></div>
            <pre class="evidence">${escapeHtml(
                JSON.stringify(finding.evidence || {}, null, 2)
            )}</pre>
        </section>
    `;

    if (canEdit) {
        wireWorkflow(finding);
        wireTicket(finding);
    }
}


async function load() {
    if (!applicationId || !findingId) {
        view.innerHTML = `
            <div class="notice notice--warning">
                No finding selected.
                <a href="/dashboard.html">Return to the portfolio</a>.
            </div>
        `;

        return;
    }

    view.innerHTML = '<div class="card empty">Loading finding…</div>';

    try {
        const [payload, tickets] = await Promise.all([
            getJson(
                `/api/applications/${encodeURIComponent(
                    applicationId
                )}/findings/${encodeURIComponent(findingId)}`
            ),
            getJson("/api/tickets").catch(() => null),
        ]);
        ticketSettings = tickets;

        const finding = {
            ...payload.finding,
            remediation: payload.remediation || null,
        };
        render(finding, Boolean(payload.can_edit));
    } catch (error) {
        view.innerHTML = `
            <div class="notice notice--error">
                ${escapeHtml(error.message || "Could not load the finding.")}
            </div>
        `;
    }
}


load();
