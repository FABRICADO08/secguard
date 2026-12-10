/*
|--------------------------------------------------------------------------
| Registering a repository
|--------------------------------------------------------------------------
| Shared by the Portfolio and My Applications pages.
*/

async function registerRepository(url) {
    const response = await apiFetch("/api/repositories/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
    });
    const result = await response.json();

    if (!response.ok || !result.success) {
        throw new Error(result.error || "Could not add this application.");
    }

    return result;
}


/* The notice shown after a repository is registered, from the register endpoint's result. */
function registrationNoticeHtml(result) {
    const capabilities = [
        result.daily_schedule
            ? "daily scans are configured (workflow schedule detected)"
            : "daily scans are not configured",
        result.manual_dispatch
            ? "manual scans are enabled"
            : "manual scans need the workflow_dispatch trigger",
    ];

    const ready = result.workflow_installed && result.daily_schedule && result.manual_dispatch
        && result.oidc_upload && result.main_checkout;

    if (!ready) {
        return `<div class="notice notice--warning" role="status">
            <strong>Application connected with setup warnings.</strong>
            ${capabilities.join("; ")}. Review the workflow configuration before relying on scheduled scans.
        </div>`;
    }

    return `<div class="notice notice--success" role="status">
        <strong>Application connected.</strong>
        ${result.workflow_created ? "SecGuard installed its scan workflow." : "The existing SecGuard workflow was preserved."}
        Daily scans are scheduled for 08:00 SAST. GitHub OIDC securely authenticates report uploads—no repository secret setup is required.
        ${result.first_scan_started
            ? " Your first scan has been queued now."
            : " The application is registered, but the first scan could not be queued. Use Run scan or inspect the workflow."}
        <a href="${escapeHtml(result.scan_actions_url || "")}" target="_blank" rel="noopener">View scan workflow</a>
        ${result.first_scan_started ? '<span id="firstScanProgress">Waiting for the first report…</span>' : ""}
    </div>`;
}
