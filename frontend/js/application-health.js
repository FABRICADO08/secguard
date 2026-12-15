/*
|--------------------------------------------------------------------------
| Application health
|--------------------------------------------------------------------------
| Latest application scan: health grades, vulnerable dependencies with the
| minimum fixing version, licences, freshness and code quality.
*/

const applicationId = currentApplicationId();

let view = null;


/*
 * The health score and the maintainability rating are two measures. The card
 * shows the rating's stars (the same figure as the section below and the
 * applications table) so one application never shows two star values.
 */
function maintainabilityAspect(aspect, maintainability) {
    const rating = maintainability && maintainability.rating;

    return rating === null || rating === undefined
        ? aspect
        : { ...(aspect || {}), stars: rating };
}


function aspectCard(title, aspect, caption) {
    const value = aspect || {};

    return `
        <section class="card span-3">
            <p class="card__title">${escapeHtml(title)}</p>
            <div class="kpi">
                ${gradeBadge(value.grade)}
                <div>
                    <div class="kpi__value">
                        ${value.score === undefined ? "-" : Number(value.score)}
                    </div>
                    ${value.stars === undefined ? "" : ratingMarkup(value.stars)}
                    <div class="kpi__label">${escapeHtml(caption)} · ${escapeHtml(titleCase(value.status || "unknown"))}</div>
                </div>
            </div>
        </section>
    `;
}


const MAINTAINABILITY_PROPERTIES = [
    ["volume", "Volume", value => `${Number(value.lines || 0).toLocaleString()} lines of code`],
    ["duplication", "Duplication", value => `${Number(value.percent || 0)}% duplicated`],
    ["unit_size", "Unit size", riskProfile],
    ["unit_complexity", "Unit complexity", riskProfile],
    ["unit_interfacing", "Unit interfacing", riskProfile],
    ["module_coupling", "Module coupling", riskProfile],
    ["component_balance", "Component balance",
        value => `${Number(value.components || 0)} components, Gini ${Number(value.gini || 0)}`],
];


function riskProfile(value) {
    const profile = value.profile || {};

    return `${Number(profile.moderate || 0)}% moderate · ${Number(profile.high || 0)}% high · ${
        Number(profile.very_high || 0)}% very high risk`;
}


function maintainabilityCard(maintainability, refactoring) {
    if (!maintainability || maintainability.rating === null || maintainability.rating === undefined) {
        return "";
    }

    const properties = maintainability.properties || {};

    const rows = MAINTAINABILITY_PROPERTIES.map(([key, label, describe]) => {
        const value = properties[key];

        return `
            <tr>
                <td data-label="Property">${escapeHtml(label)}</td>
                <td data-label="Rating">${value ? ratingMarkup(value.rating) : '<span class="muted">Not measured</span>'}</td>
                <td data-label="Detail">${value ? escapeHtml(describe(value)) : ""}</td>
            </tr>
        `;
    });

    return `
        <section class="card">
            <div class="card__head">
                <h2>Maintainability rating</h2>
                ${ratingMarkup(maintainability.rating)}
            </div>
            <p class="muted">
                ISO 25010-style rating from ${Number(maintainability.units || 0)} units
                (functions and methods); each property is rated from 0.5 to 5.5 stars.
            </p>
            <p class="refactoring-effort"><strong>${refactoring && typeof refactoring.effort_minutes === "number" && Number.isFinite(refactoring.effort_minutes) && refactoring.effort_minutes >= 0 ? `${(refactoring.effort_minutes / 480).toFixed(2)} estimated days` : "Estimate unavailable"}</strong> <span class="muted">for complexity candidates · 8-hour days</span></p>
            ${table(["Property", "Rating", "Detail"], rows, "No source code measured.")}
        </section>
    `;
}


function percent(value) {
    return value === null || value === undefined
        ? "-"
        : `${Math.round(Number(value) * 100)}%`;
}


function worstSeverity(vulnerabilities) {
    return vulnerabilities
        .map(item => item.severity)
        .sort((left, right) => severityRank(left) - severityRank(right))[0] || "low";
}


function vulnerableRow(dependency) {
    const fix = dependency.remediation || {};

    const severity = worstSeverity(dependency.vulnerabilities);

    const upgrade = fix.target
        ? `<strong class="mono">${escapeHtml(fix.target)}</strong>
           ${fix.breaking ? '<span class="pill">major upgrade</span>' : ""}
           ${fix.breaking && fix.non_breaking_target
               ? `<div class="row-meta">Non-breaking: <span class="mono">${
                   escapeHtml(fix.non_breaking_target)}</span></div>`
               : ""}`
        : '<span class="muted">No fixed release</span>';

    return `
        <tr class="row-${escapeHtml(severity)}">
            <td data-label="Package">
                <div>
                    <span class="row-title">${escapeHtml(dependency.name)}</span>
                    <div class="row-meta mono">
                        ${escapeHtml(dependency.version || dependency.spec)}
                        · ${escapeHtml(dependency.manifest)}
                    </div>
                </div>
            </td>
            <td data-label="Advisories">
                ${dependency.vulnerabilities.map(item => `
                    <div>
                        <span class="chip-count ${escapeHtml(item.severity)}">
                            ${SEVERITY_INITIAL[item.severity] || ""}
                        </span>
                        <a class="mono" href="${escapeHtml(item.url || item.source_url || "#")}"
                            target="_blank" rel="noopener">${escapeHtml(item.id)}</a>
                        <span class="pill">${escapeHtml(item.source || "source unknown")}</span>
                        <span class="muted">${escapeHtml(item.summary || "")}</span>
                        ${item.source_modified_at
                            ? `<div class="row-meta">Source updated ${escapeHtml(formatDateTime(item.source_modified_at))}</div>`
                            : ""}
                    </div>
                `).join("")}
            </td>
            <td data-label="Minimum fix">${upgrade}</td>
            <td data-label="Reachability">
                <span class="pill">${escapeHtml(dependency.reachability || "unknown")}</span>
            </td>
        </tr>
    `;
}


function dependencyRow(dependency) {
    const freshness = dependency.freshness || {};

    const behind = freshness.behind
        ? freshness.behind.major
            ? `${freshness.behind.major} major`
            : freshness.behind.minor
                ? `${freshness.behind.minor} minor`
                : freshness.behind.patch
                    ? `${freshness.behind.patch} patch`
                    : "Up to date"
        : "-";

    return `
        <tr>
            <td data-label="Package">
                <div>
                    <span class="row-title">${escapeHtml(dependency.name)}</span>
                    <div class="row-meta">
                        ${escapeHtml(dependency.ecosystem)}
                        · ${dependency.direct ? "direct" : "transitive"}
                        · ${escapeHtml(dependency.scope)}
                    </div>
                </div>
            </td>
            <td data-label="Version" class="mono">
                ${escapeHtml(dependency.version || dependency.spec || "-")}
            </td>
            <td data-label="Latest" class="mono">
                ${escapeHtml(freshness.latest || "-")}
            </td>
            <td data-label="Behind">${escapeHtml(behind)}</td>
            <td data-label="Licence">
                ${escapeHtml(dependency.license_spdx || dependency.license || "-")}
                ${dependency.license_category
                    ? `<div class="row-meta">${escapeHtml(dependency.license_category)}</div>`
                    : ""}
                <div class="row-meta">Policy: ${escapeHtml(titleCase(String((dependency.license_policy || {}).status || "unknown").replaceAll("_", " ")))}</div>
                <div class="row-meta">Source: ${escapeHtml((dependency.license_provenance || {}).source || "unavailable")} · observed ${escapeHtml((dependency.license_provenance || {}).observed_at || "unknown")}</div>
                ${(dependency.license_policy || {}).exception
                    ? `<div class="row-meta">Exception owner: ${escapeHtml(dependency.license_policy.exception.owner || "unknown")} · until ${escapeHtml(dependency.license_policy.exception.expires || "unknown")}</div><div class="row-meta">${escapeHtml(dependency.license_policy.exception.reason || "")}</div>`
                    : ""}
            </td>
            <td data-label="Reachability">
                <span class="pill">${escapeHtml(dependency.reachability || "unknown")}</span>
            </td>
        </tr>
    `;
}


function hotspotRow(hotspot) {
    return `
        <tr>
            <td data-label="Function">
                <div>
                    <span class="row-title mono">${escapeHtml(hotspot.name)}</span>
                    <div class="row-meta mono">
                        ${escapeHtml(hotspot.path)}:${Number(hotspot.line)}
                    </div>
                </div>
            </td>
            <td data-label="Cyclomatic">${Number(hotspot.cyclomatic)}</td>
            <td data-label="Cognitive">${Number(hotspot.cognitive)}</td>
            <td data-label="Lines">${Number(hotspot.lines)}</td>
        </tr>
    `;
}


function refactoringRows(plan) {
    return plan && Array.isArray(plan.candidates) ? plan.candidates.filter(item => item && typeof item === "object") : [];
}

function refactoringRow(candidate) {
    return `
        <tr>
            <td data-label="Function"><span class="row-title mono">${escapeHtml(candidate.name)}</span><div class="row-meta mono">${escapeHtml(candidate.path)}:${escapeHtml(candidate.line)}</div></td>
            <td data-label="Complexity">${escapeHtml(candidate.cyclomatic)}</td>
            <td data-label="Estimated gain">${escapeHtml(candidate.estimated_gain)} stars</td>
            <td data-label="Estimated effort">${escapeHtml(candidate.effort_minutes)} min</td>
        </tr>
    `;
}

function table(headers, rows, empty) {
    return rows.length
        ? `
            <div class="table-wrap">
                <table class="data">
                    <thead><tr>${headers.map(
                        header => `<th>${escapeHtml(header)}</th>`
                    ).join("")}</tr></thead>
                    <tbody>${rows.join("")}</tbody>
                </table>
            </div>
        `
        : `<div class="empty">${escapeHtml(empty)}</div>`;
}


function mendixAreaCoverage(project) {
    const areas = Object.entries(project.model_area_coverage || {});
    if (!areas.length) {
        return '<p class="row-meta">Model-area coverage was not included in this report.</p>';
    }
    const rows = areas.map(([name, area]) => {
        const limitations = (area.limitations || []).map(item => escapeHtml(item)).join("; ");
        const actionTypes = (area.unparsed_action_types || []).map(item => escapeHtml(item)).join(", ");
        return `<li>
            <strong>${escapeHtml(name)}</strong> · ${escapeHtml(area.status || "unknown")}
            · ${Number(area.elements || 0)} elements
            ${limitations ? `<div class="row-meta">${limitations}</div>` : ""}
            ${actionTypes ? `<div class="row-meta">Unmapped action types: ${actionTypes}</div>` : ""}
        </li>`;
    });
    return `<details class="mendix-coverage-details">
        <summary>Model-area coverage (${areas.length})</summary>
        <ul class="recommendation-list">${rows.join("")}</ul>
    </details>`;
}


function mendixCard(mendix) {
    if (!mendix || !(mendix.projects || []).length) {
        return "";
    }

    const rows = mendix.projects.map(project => {
        const coverageStatus = project.coverage_status || "unknown";
        const coverageLabel = coverageStatus === "complete"
            ? "Supported model areas covered"
            : coverageStatus === "partial"
                ? "Partial model coverage"
                : "Model coverage unknown";
        const result = project.analyzed
            ? `${Number(project.findings || 0)} findings · ${Number(project.entities || 0)} entities · ${coverageLabel}`
            : `Not exported · ${project.reason || "Project export did not complete"}`;
        return `<tr>
            <td data-label="Project" class="mono">${escapeHtml(project.path)}</td>
            <td data-label="Export and coverage">
                ${escapeHtml(result)}
                ${mendixAreaCoverage(project)}
            </td>
        </tr>`;
    });

    const coverageStatus = mendix.coverage_status || "unknown";
    const explanation = coverageStatus === "complete"
        ? "All exported Mendix projects have complete coverage for the supported model areas listed below."
        : "A successful project export does not mean every model area was semantically analysed. Partial, inventory-only and unknown areas are shown below and keep the overall scan incomplete.";

    return `
        <section class="card">
            <div class="card__head">
                <h2>Mendix model coverage</h2>
                <span class="pill ${coverageStatus === "complete" ? "pill--met" : "pill--missed"}">${escapeHtml(coverageStatus)}</span>
            </div>
            <p class="muted">${escapeHtml(explanation)}</p>
            ${table(["Project", "Export and model coverage"], rows, "")}
        </section>
    `;
}

function scanCoverageCard(scan) {
    if (!scan || typeof scan !== "object") return "";
    const coverage = scan.coverage || {};
    const provenance = scan.provenance || {};
    const ecosystems = coverage.ecosystem_coverage || [];
    const history = coverage.git_history || {};
    const mendixTotal = Number(coverage.mendix_projects || 0);
    const mendixCoverageMetrics = mendixTotal
        ? `<dt>Mendix project exports</dt><dd>${Number(coverage.mendix_projects_exported ?? coverage.mendix_projects_analyzed ?? 0)} / ${mendixTotal}</dd>
           <dt>Mendix projects with complete model coverage</dt><dd>${Number(coverage.mendix_projects_fully_covered || 0)}</dd>
           <dt>Mendix projects with partial model coverage</dt><dd>${Number(coverage.mendix_projects_partial_model_coverage || 0)}</dd>
           <dt>Mendix projects with unknown coverage</dt><dd>${Number(coverage.mendix_projects_coverage_unknown || 0)}</dd>`
        : "";
    const limitations = scan.limitations || [];
    const ecosystemRows = ecosystems.map(item => `
        <tr>
            <td>${escapeHtml(item.ecosystem || "Unknown")}</td>
            <td>${Number(item.dependencies || 0)}</td>
            <td>${Number(item.versioned_dependencies || 0)}</td>
            <td>${Number(item.unresolved_dependencies || 0)}</td>
            <td>${escapeHtml(item.advisory_status || "unknown")}</td>
        </tr>
    `);
    const limitationRows = limitations.length
        ? `<ul class="recommendation-list">${limitations.map(item => `
            <li><strong>${escapeHtml(item.platform || "Analysis")}</strong>
                ${item.path ? `<span class="mono">${escapeHtml(item.path)}</span> · ` : ""}
                ${escapeHtml(item.reason || "Coverage limitation")}
            </li>
        `).join("")}</ul>`
        : '<p class="muted">No coverage limitations were reported for this scan.</p>';
    return `
        <section class="card" id="scan-coverage">
            <div class="card__head">
                <h2>Scan coverage</h2>
                <span class="pill ${scan.status === "partial" ? "pill--missed" : "pill--met"}">${escapeHtml(scan.status || "unknown")}</span>
            </div>
            <dl class="pairs">
                <dt>Dependencies discovered</dt><dd>${Number(coverage.dependencies || 0)}</dd>
                <dt>Versioned dependencies</dt><dd>${Number(coverage.versioned_dependencies || 0)}</dd>
                <dt>Advisory source</dt><dd>${escapeHtml(coverage.advisory_source || "OSV")} · ${escapeHtml(coverage.advisory_status || "unknown")}</dd>
                <dt>Unsupported manifests</dt><dd>${Number(coverage.unsupported_manifests || 0)}</dd>
                ${mendixCoverageMetrics}
                <dt>Git-history secrets</dt><dd>${escapeHtml(history.status || "unknown")} · ${Number(history.commits_scanned || 0)} / ${Number(history.commit_limit || 0)} commits</dd>
                <dt>Provider / trigger</dt><dd>${escapeHtml(provenance.provider || "-")} · ${escapeHtml(provenance.trigger || "-")}</dd>
                <dt>Commit / ref</dt><dd class="mono">${escapeHtml(provenance.commit || "-")} · ${escapeHtml(provenance.ref || "-")}</dd>
            </dl>
            <h3>Coverage by ecosystem</h3>
            ${table(["Ecosystem", "Dependencies", "Versioned", "Unresolved", "Advisories"], ecosystemRows, "No supported dependency ecosystems were detected.")}
            ${limitationRows}
        </section>
    `;
}


function isSupplyChainFinding(finding) {
    const rule = String(finding.rule_id || "");
    return rule.startsWith("REPO-SUP-") ||
        ["REPO-DEP-002", "REPO-DEP-003", "REPO-DEP-004", "REPO-DEP-005", "REPO-DEP-006", "REPO-DEP-007"].includes(rule);
}


function supplyChainRow(finding) {
    const evidence = finding.evidence || {};
    const detail = "/finding-detail.html?application=" + encodeURIComponent(applicationId) +
        "&finding=" + encodeURIComponent(finding.id || "");
    return '<tr class="row-' + escapeHtml(finding.severity || "low") + '">' +
        '<td data-label="Package"><a class="row-title" href="' + detail + '">' +
        escapeHtml(evidence.package || finding.title) + '</a><div class="row-meta">' +
        escapeHtml(evidence.ecosystem || "Ecosystem unknown") + ' · ' +
        escapeHtml(finding.rule_id || "") + '</div></td>' +
        '<td data-label="Signal">' + escapeHtml(finding.title || "Supply-chain signal") + '</td>' +
        '<td data-label="Confidence"><span class="pill">' +
        escapeHtml(finding.confidence || "unknown") + '</span></td>' +
        '<td data-label="Observed">' +
        escapeHtml(evidence.observed_at ? formatDateTime(evidence.observed_at) : "Not recorded") +
        '</td></tr>';
}


function supplyChainCard(findings, policy) {
    const ecosystems = [...new Set(findings.map(item =>
        String((item.evidence || {}).ecosystem || "").trim()
    ).filter(Boolean))].sort();
    const ecosystemOptions = ['<option value="">All ecosystems</option>'].concat(
        ecosystems.map(value => '<option value="' + escapeHtml(value.toLowerCase()) +
            '">' + escapeHtml(value) + '</option>')
    ).join("");
    const ruleOptions = ['<option value="">All risk signals</option>'].concat(
        [...new Set(findings.map(item => item.rule_id))].sort().map(value =>
            '<option value="' + escapeHtml(value) + '">' + escapeHtml(value) + '</option>'
        )
    ).join("");
    const thresholds = policy || {};
    return '<section class="card" id="supply-chain-risk">' +
        '<div class="card__head"><h2>Supply-chain risk (' + findings.length + ')</h2>' +
        '<div class="toolbar"><label class="sr-only" for="supplyChainEcosystem">Filter by ecosystem</label>' +
        '<select id="supplyChainEcosystem" aria-label="Filter by ecosystem">' + ecosystemOptions + '</select>' +
        '<label class="sr-only" for="supplyChainRule">Filter by signal</label>' +
        '<select id="supplyChainRule" aria-label="Filter by risk signal">' + ruleOptions + '</select></div></div>' +
        '<p class="card__subtitle">Heuristic package-risk indicators, not confirmed vulnerabilities. ' +
        'Popularity or a small maintainer base alone does not prove malicious intent. Policy: new package ' +
        Number(thresholds.new_package_days ?? 90) + ' days · low adoption below ' +
        Number(thresholds.low_adoption_weekly_downloads ?? 1000) + ' weekly downloads.</p>' +
        '<div class="table-wrap"><table class="data"><thead><tr><th>Package</th><th>Signal</th>' +
        '<th>Confidence</th><th>Observed</th></tr></thead><tbody id="supplyChainRows"></tbody></table></div>' +
        '<p class="muted" id="supplyChainEmpty" hidden>No supply-chain risk signals match these filters.</p></section>';
}


function paintSupplyChain(findings) {
    const ecosystem = document.getElementById("supplyChainEcosystem").value;
    const rule = document.getElementById("supplyChainRule").value;
    const matching = findings.filter(item =>
        (!ecosystem || String((item.evidence || {}).ecosystem || "").toLowerCase() === ecosystem) &&
        (!rule || item.rule_id === rule)
    );
    document.getElementById("supplyChainRows").innerHTML = matching.map(supplyChainRow).join("");
    document.getElementById("supplyChainEmpty").hidden = matching.length > 0;
}


function render(application, access, healthHistory = []) {
    const report = application.repository || {};
    const meta = report.repository || {};
    const health = report.health || {};
    const statistics = report.statistics || {};
    const advisorySource = (report.advisory_sources || {}).osv || {};
    const advisoryStatus = advisorySource.status || statistics.advisory_lookup_status || "unknown";
    const advisoryStatusLabel = titleCase(advisoryStatus.replaceAll("_", " "));
    const advisoryWarning = ["partial", "unavailable", "disabled", "unknown"].includes(advisoryStatus);
    const freshness = report.freshness || {};
    const licenses = report.licenses || {};
    const quality = report.quality || {};
    const metrics = quality.metrics || {};
    const dependencies = report.dependencies || [];

    const vulnerable = dependencies
        .filter(item => (item.vulnerabilities || []).length)
        .sort(
            (left, right) =>
                severityRank(worstSeverity(left.vulnerabilities)) -
                severityRank(worstSeverity(right.vulnerabilities))
        );

    const security = application.security || {};
    const supplyChainFindings = (security.findings || []).filter(isSupplyChainFinding);
    const supplyChainPolicy = report.supply_chain || {};
    const licensePolicy = report.license_policy || {};

    const sbom = format =>
        `/api/applications/${encodeURIComponent(applicationId)}/sbom?format=${format}`;

    view.innerHTML = `
        ${pageHeading("SYSTEM / MAINTAINABILITY", "Maintainability", `Review code quality, maintainability and supporting health indicators for ${application.name || systemName(meta.name)}.`)}
        <div id="scanNotice"></div>

        <nav class="system-tabs" id="healthTabs" aria-label="Sections of this system">
            ${HEALTH_TABS.map(([key, label]) => `<a href="#${key}" data-tab-link="${key}">${label}</a>`).join("")}
        </nav>

        <section class="card">
            <div class="card__head">
                <h2 id="applicationName">${escapeHtml(application.name || systemName(meta.name))}</h2>
                <form class="toolbar" id="renameForm" hidden>
                    <div class="field">
                        <input
                            type="text"
                            id="renameInput"
                            maxlength="80"
                            aria-label="Application name"
                            value="${escapeHtml(application.name || systemName(meta.name))}"
                        >
                    </div>
                    <button class="button" type="submit">Save</button>
                    <button class="button button--ghost" id="renameCancel" type="button">Cancel</button>
                </form>
                <div class="toolbar">
                    ${access.can_rename
                        ? '<button class="button button--ghost" id="renameStart" type="button">Rename</button>'
                        : ""}
                    ${access.can_trigger
                        ? '<button class="button" id="runScan" type="button">Run scan</button>'
                        : ""}
                    <a class="button button--ghost" href="${sbom("cyclonedx")}">
                        CycloneDX SBOM
                    </a>
                    <a class="button button--ghost" href="${sbom("spdx")}">
                        SPDX SBOM
                    </a>
                    <a class="button button--ghost"
                        href="/api/applications/${encodeURIComponent(applicationId)}/report.pdf">
                        PDF report
                    </a>
                </div>
            </div>
            <dl class="pairs">
                <dt>Scanned</dt>
                <dd>${escapeHtml(formatDateTime(report.generated_at || application.updated_at))}</dd>
                <dt>Commit</dt>
                <dd class="mono">${escapeHtml((meta.commit || "-").slice(0, 12))}
                    ${meta.ref ? `· ${escapeHtml(meta.ref)}` : ""}</dd>
                <dt>Trigger</dt>
                <dd>${escapeHtml(meta.trigger || "-")}</dd>
                <dt>Project licence</dt>
                <dd>${escapeHtml(licenses.project || meta.license || "Not declared")}</dd>
            </dl>
        </section>

        <div class="kpi-grid">
            ${aspectCard("Overall health", health.overall, "weighted score")}
            ${aspectCard("Security", health.security, `${security.total_findings || 0} findings`)}
            ${aspectCard("Open source", health.open_source,
                `${statistics.dependencies || 0} dependencies`)}
            ${aspectCard("Maintainability", maintainabilityAspect(health.maintainability, report.maintainability),
                `${(quality.findings || []).length} issues`)}
        </div>

        ${healthExplanationCard(health)}
        ${healthHistoryCard(healthHistory)}

        <div id="maintainability">
            ${maintainabilityCard(report.maintainability, quality.refactoring)}
        </div>

        <div id="architecture">
            ${mendixCard(report.mendix)}
        </div>

        <section class="card" id="security-insights">
            <div class="card__head">
                <h2>Vulnerable dependencies (${vulnerable.length})</h2>
                <span id="fixPullRequestSlot"></span>
                <a class="chip" href="/findings.html?application=${encodeURIComponent(applicationId)}">
                    All findings
                </a>
            </div>
            <div id="fixNotice"></div>
            ${severityLegend(security.severity_counts || {})}
            ${table(
                ["Package", "Advisories", "Minimum fix", "Reachability"],
                vulnerable.map(vulnerableRow),
                "No known vulnerable dependency."
            )}
        </section>

        ${scanCoverageCard(report.scan)}
        ${supplyChainCard(supplyChainFindings, supplyChainPolicy.policy)}
        <section class="card" id="licence-policy">
            <h2>Licence policy</h2>
            <div class="kpi-grid">
                <div><strong>${Number(licensePolicy.violations || 0)}</strong><div class="muted">Violations</div></div>
                <div><strong>${Number(licensePolicy.review_required || 0)}</strong><div class="muted">Review required</div></div>
                <div><strong>${Number(licensePolicy.exceptions || 0)}</strong><div class="muted">Active exceptions</div></div>
            </div>
            <p class="card__subtitle">Policy snapshot ${escapeHtml(licensePolicy.observed_at || "not evaluated")}. Unknown and non-permissive licences require review unless explicitly approved.</p>
            <a href="/portfolio-open-source.html">View portfolio compliance inventory</a>
        </section>

        <div class="grid-two" id="open-source">
            <section class="card">
                <h2>Dependency freshness</h2>
                <div class="metric-list">
                    <div><strong>${freshness.freshness_index ?? "-"}${
                        freshness.freshness_index === null || freshness.freshness_index === undefined ? "" : "%"
                    }</strong><span class="muted">freshness index</span></div>
                    <div><strong>${Number(freshness.major_behind || 0)}</strong>
                        <span class="muted">major versions behind</span></div>
                    <div><strong>${Number(freshness.minor_behind || 0)}</strong>
                        <span class="muted">minor versions behind</span></div>
                    <div><strong>${Number(freshness.libyears || 0)}</strong>
                        <span class="muted">libyears</span></div>
                </div>
            </section>

            <section class="card">
                <h2>Advisory intelligence</h2>
                <div class="metric-list">
                    <div><strong>${escapeHtml(advisoryStatusLabel)}</strong>
                        <span class="muted">OSV source status</span></div>
                    <div><strong>${Number(advisorySource.query_count || 0)}</strong>
                        <span class="muted">versioned dependencies queried</span></div>
                    <div><strong>${Number(advisorySource.matched_advisories || 0)}</strong>
                        <span class="muted">advisories matched</span></div>
                    <div><strong>${escapeHtml(formatDateTime(advisorySource.latest_record_modified_at) || "-")}</strong>
                        <span class="muted">latest upstream advisory update</span></div>
                    <div><strong>${escapeHtml(formatDateTime(advisorySource.checked_at) || "-")}</strong>
                        <span class="muted">last OSV check</span></div>
                </div>
                <div class="notice ${advisoryWarning ? "notice--warning" : "notice--info"}" role="status">
                    ${advisoryWarning
                        ? "Advisory coverage is incomplete. A missing advisory result must not be treated as a clean dependency scan."
                        : advisoryStatus === "not_applicable"
                            ? "No versioned dependencies required an OSV lookup."
                            : advisoryStatus === "available"
                            ? "OSV lookup completed for this scan."
                            : "Advisory source status is not recorded for this scan."}
                </div>
            </section>
            <section class="card">
                <h2>Licences</h2>
                <div class="metric-list">
                    ${Object.entries(licenses.categories || {}).map(
                        ([category, count]) => `
                            <div><strong>${Number(count)}</strong>
                                <span class="muted">${escapeHtml(category)}</span></div>
                        `
                    ).join("") || '<div class="muted">No licence data.</div>'}
                </div>
            </section>
        </div>

        <section class="card" id="code-quality">
            <h2>Code quality</h2>
            <div class="metric-list">
                <div><strong>${Number(metrics.code_lines || 0)}</strong>
                    <span class="muted">lines of code</span></div>
                <div><strong>${metrics.average_complexity ?? "-"}</strong>
                    <span class="muted">avg. complexity</span></div>
                <div><strong>${percent(metrics.duplication_ratio)}</strong>
                    <span class="muted">duplication</span></div>
                <div><strong>${percent(metrics.docstring_coverage)}</strong>
                    <span class="muted">docstring coverage</span></div>
                <div><strong>${percent(metrics.type_annotation_coverage)}</strong>
                    <span class="muted">type annotations</span></div>
                <div><strong>${Math.round(Number(metrics.technical_debt_minutes || 0) / 60)} h</strong>
                    <span class="muted">technical debt</span></div>
            </div>
            <div class="card__head refactoring-heading">
                <h3>Refactoring candidates</h3>
                ${quality.refactoring ? '<button class="button button--ghost" type="button" id="exportRefactoring">Export CSV</button>' : ""}
            </div>
            <p class="card__subtitle">Ranked by modeled rating gain per effort. Each estimate assumes one Python function is reduced to complexity 5 without changing its size. Effort is a heuristic; individual gains are not additive.</p>
            ${table(
                ["Function", "Complexity", "Estimated gain", "Estimated effort"],
                refactoringRows(quality.refactoring).map(refactoringRow),
                quality.refactoring ? "No complexity candidates found." : "Run a new scan to generate refactoring estimates."
            )}
            <h3>Complexity hotspots</h3>
            ${table(
                ["Function", "Cyclomatic", "Cognitive", "Lines"],
                (quality.hotspots || []).slice(0, 10).map(hotspotRow),
                "No complex functions."
            )}
        </section>

        <section class="card" id="dependencies">
            <h2>Open-source components (${dependencies.length})</h2>
            ${table(
                ["Package", "Version", "Latest", "Behind", "Licence", "Reachability"],
                dependencies.map(dependencyRow),
                "No dependency manifests found."
            )}
        </section>
    `;

    document.getElementById("exportRefactoring")?.addEventListener("click", () => {
        downloadCsv("secguard-refactoring.csv", [
            ["Function", "Path", "Line", "Complexity", "Estimated gain (stars)", "Estimated effort (minutes)"],
            ...refactoringRows(quality.refactoring).map(item => [item.name, item.path, item.line, item.cyclomatic, item.estimated_gain, item.effort_minutes]),
        ]);
    });
    bindHealthTabs();
    bindRename(meta.name);
    bindFixPullRequest(access);

    document.getElementById("supplyChainEcosystem").addEventListener("change", () => paintSupplyChain(supplyChainFindings));
    document.getElementById("supplyChainRule").addEventListener("change", () => paintSupplyChain(supplyChainFindings));
    paintSupplyChain(supplyChainFindings);

    const run = document.getElementById("runScan");

    if (run) {
        run.addEventListener("click", async () => {
            const notice = document.getElementById("scanNotice");

            run.disabled = true;

            try {
                const baseline = application.updated_at || report.generated_at || "";
                const result = await triggerRepositoryScan(meta.name);

                notice.innerHTML = `
                    <div class="notice notice--info" role="status" aria-live="polite">
                        Scan queued. This workspace will refresh when the new report is published.
                        <a href="${escapeHtml(result.actions_url)}" target="_blank" rel="noopener">
                            View workflow
                        </a>
                        <span id="scanProgress">Waiting for GitHub Actions…</span>
                    </div>
                `;

                for (let attempt = 0; attempt < 40; attempt += 1) {
                    await new Promise(resolve => window.setTimeout(resolve, 15000));
                    try {
                        const latest = await getJson(
                            `/api/applications/${encodeURIComponent(applicationId)}`
                        );
                        const updatedAt = latest.application && latest.application.updated_at;
                        if (updatedAt && updatedAt !== baseline) {
                            window.location.reload();
                            return;
                        }
                    } catch {
                        // Keep monitoring through transient API or network errors.
                    }
                    const progress = document.getElementById("scanProgress");
                    if (progress) progress.textContent = `Still waiting… (${attempt + 1}/40)`;
                }

                run.disabled = false;
                const progress = document.getElementById("scanProgress");
                if (progress) progress.textContent = "The scan is taking longer than expected. Check the workflow status.";
            } catch (error) {
                run.disabled = false;
                notice.innerHTML = `
                    <div class="notice notice--error">${escapeHtml(error.message)}</div>
                `;
            }
        });
    }
}


function bindRename(fullName) {
    const start = document.getElementById("renameStart");

    if (!start) {
        return;
    }

    const form = document.getElementById("renameForm");
    const heading = document.getElementById("applicationName");
    const input = document.getElementById("renameInput");

    const toggle = editing => {
        form.hidden = !editing;
        heading.hidden = editing;
        start.hidden = editing;

        if (editing) {
            input.focus();
        }
    };

    start.addEventListener("click", () => toggle(true));

    document.getElementById("renameCancel").addEventListener("click", () => toggle(false));

    form.addEventListener("submit", async event => {
        event.preventDefault();

        const notice = document.getElementById("scanNotice");

        try {
            const label = await renameApplication(fullName, input.value);

            heading.textContent = label;
            input.value = label;
            notice.innerHTML = "";
            toggle(false);
        } catch (error) {
            notice.innerHTML = `
                <div class="notice notice--error">${escapeHtml(error.message)}</div>
            `;
        }
    });
}


function fixUrl() {
    return `/api/applications/${encodeURIComponent(applicationId)}/fix-pull-request`;
}


async function openFixPullRequest(button) {
    const notice = document.getElementById("fixNotice");

    button.disabled = true;

    try {
        const response = await apiFetch(fixUrl(), { method: "POST" });
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Could not open the pull request.");
        }

        notice.innerHTML = `
            <div class="notice notice--success">
                Pull request opened with ${Number(data.upgrades.length)} upgrade(s).
                <a href="${escapeHtml(data.url)}" target="_blank" rel="noopener">Review it on GitHub</a>
            </div>
        `;
    } catch (error) {
        button.disabled = false;
        notice.innerHTML = `<div class="notice notice--error">${escapeHtml(error.message)}</div>`;
    }
}


async function bindFixPullRequest(access) {
    const slot = document.getElementById("fixPullRequestSlot");

    if (!slot || !access || !access.can_trigger) {
        return;
    }

    let plan;

    try {
        plan = await getJson(fixUrl());
    } catch {
        return;
    }

    if (!plan.upgrades.length) {
        return;
    }

    slot.innerHTML = `
        <button class="button" id="fixPullRequest" type="button"
            title="Upgrade ${Number(plan.upgrades.length)} vulnerable direct dependency declaration(s) in a GitHub pull request">
            Open fix pull request
        </button>
    `;

    const button = document.getElementById("fixPullRequest");
    button.addEventListener("click", () => openFixPullRequest(button));
}


async function repositoryAccess(me, application) {
    const none = { can_trigger: false, can_rename: false };

    if (me.github_enabled && !me.authenticated) {
        return none;
    }

    const name = String(
        ((application.repository || {}).repository || {}).name || ""
    ).toLowerCase();

    try {
        const data = await getJson("/api/repositories");

        const item = (data.repositories || []).find(
            entry => String(entry.name).toLowerCase() === name
        );

        return item
            ? { can_trigger: Boolean(item.can_trigger), can_rename: Boolean(item.can_rename) }
            : none;
    } catch {
        return none;
    }
}


async function load() {
    const me = await currentUser();

    view = renderShell({
        scope: "system",
        active: "health",
        period: false,
        applicationId,
        breadcrumbs: [
            { text: "Portfolio", href: "/dashboard.html" },
            { text: "Application Health" },
        ],
    });

    if (!applicationId) {
        view.innerHTML = `
            <div class="card empty">
                Pick an application from <a href="/dashboard.html">Portfolio</a>.
            </div>
        `;

        return;
    }

    rememberApplication(applicationId);

    view.innerHTML = '<div class="card empty">Loading application…</div>';

    try {
        const data = await getJson(
            `/api/applications/${encodeURIComponent(applicationId)}`
        );

        if (data.application.platform !== "Repository") {
            window.location.replace(
                `/system-security.html?application=${encodeURIComponent(applicationId)}`
            );

            return;
        }

        const access = await repositoryAccess(me, data.application);
        const historyData = await getJson(
            `/api/applications/${encodeURIComponent(applicationId)}/health-history`
        ).catch(() => ({ history: [] }));
        render(data.application, access, historyData.history || []);
    } catch (error) {
        view.innerHTML = `
            <div class="notice notice--error">
                ${escapeHtml(error.message || "Could not load application.")}
                ${me.github_enabled && !me.authenticated
                    ? ` <a href="${escapeHtml(signInUrl())}">Sign in with GitHub</a>`
                    : ""}
            </div>
        `;
    }
}


load();


/*
|--------------------------------------------------------------------------
| Tabs
|--------------------------------------------------------------------------
| One section at a time. The tab is the URL hash, so each one is linkable;
| the older in-page anchors (#open-source, #dependencies ...) still resolve.
*/

const HEALTH_TABS = [
    ["overview", "Overview"],
    ["security", "Security"],
    ["maintainability", "Maintainability"],
    ["architecture", "Architecture"],
    ["opensource", "Open source"],
];

const TAB_OF_ANCHOR = {
    "security-insights": "security",
    "maintainability": "maintainability",
    "code-quality": "maintainability",
    "architecture": "architecture",
    "open-source": "opensource",
    "licence-policy": "opensource",
    "supply-chain-risk": "opensource",
    "dependencies": "opensource",
};


function tabFromHash() {
    const name = decodeURIComponent(location.hash.slice(1));

    if (HEALTH_TABS.some(([key]) => key === name)) {
        return name;
    }

    return TAB_OF_ANCHOR[name] || "overview";
}


function bindHealthTabs() {
    const nav = document.getElementById("healthTabs");
    const children = [...view.children].filter(child => child !== nav && child.id !== "scanNotice");
    const header = children.find(child => child.matches("section.card"));

    const tabOf = child =>
        child === header ? "all" : TAB_OF_ANCHOR[child.id] || "overview";

    const architecture = children.find(child => child.id === "architecture");

    if (architecture && !architecture.textContent.trim()) {
        nav.querySelector('[data-tab-link="architecture"]').hidden = true;
    }

    const show = () => {
        const active = tabFromHash();

        children.forEach(child => {
            const tab = tabOf(child);

            child.hidden = tab !== "all" && tab !== active;
        });

        nav.querySelectorAll("[data-tab-link]").forEach(link => {
            if (link.dataset.tabLink === active) {
                link.setAttribute("aria-current", "page");
            } else {
                link.removeAttribute("aria-current");
            }
        });
    };

    window.addEventListener("hashchange", show);
    show();
}
