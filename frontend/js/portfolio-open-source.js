/*
|--------------------------------------------------------------------------
| Portfolio open-source health
|--------------------------------------------------------------------------
| Every third-party library across the latest scan of each system: which
| systems ship it, at which versions, and with which advisories, version
| lag and licence.
*/

const view = renderShell({
    scope: "portfolio",
    active: "opensource",
    period: false,
    breadcrumbs: [
        { text: "Portfolio", href: "/dashboard.html" },
        { text: "Open Source Health" },
    ],
});


const LIBRARY_FILTERS = {
    all: ["All libraries", () => true],
    vulnerable: ["With known vulnerabilities", library => library.advisories.length > 0],
    outdated: ["Major versions behind", library => library.major_behind > 0],
    licence: ["Licence risk", library => library.license_risk],
    policy: ["Policy violations", library => library.license_policy_violations > 0],
    review: ["Policy review required", library => library.license_policy_reviews > 0],
};

const LIBRARY_SEVERITY_ORDER = { critical: 5, high: 4, medium: 3, low: 2, informational: 1 };


let overview = null;
let supplyChainFindings = [];

function openSourceHeading() {
    return pageHeading("PORTFOLIO / OPEN SOURCE", "Open source health", "Understand dependency risk and licence compliance across your systems.");
}

function emptyOpenSource() {
    return `
        ${openSourceHeading()}
        <div class="portfolio-empty-grid">
            <section class="card portfolio-welcome">
                <p class="portfolio-heading__eyebrow">DEPENDENCY INSIGHTS</p>
                <h2>Make your open source risks visible.</h2>
                <p>Analyze a system to discover its dependencies, known vulnerabilities, and licence risks.</p>
                <div class="portfolio-welcome__actions">
                    <a class="button" href="/dashboard.html#add-system">Add a system</a>
                    <a class="button button--ghost" href="/index.html">Run a scan</a>
                </div>
            </section>
            <section class="card portfolio-next">
                <div class="card__head"><h2>What you can track</h2></div>
                <div class="security-insight"><strong>Vulnerable libraries</strong><p>Find dependencies with known security advisories.</p></div>
                <div class="security-insight"><strong>Version freshness</strong><p>Identify libraries that are behind their current releases.</p></div>
                <div class="security-insight"><strong>Licence policy</strong><p>Review dependency licences and policy decisions.</p></div>
            </section>
        </div>
    `;
}


function healthLink(systemId) {
    return `/application-health.html?application=${encodeURIComponent(systemId)}`;
}


function kpi(title, value, label, span) {
    return `
        <section class="card ${span}">
            <p class="card__title">${escapeHtml(title)}</p>
            <div class="kpi">
                <div>
                    <div class="kpi__value">${Number(value) || 0}</div>
                    <div class="kpi__label">${escapeHtml(label)}</div>
                </div>
            </div>
        </section>
    `;
}


function advisoryMarkup(advisory) {
    return `
        <div>
            <span class="chip-count ${escapeHtml(advisory.severity)}">
                ${SEVERITY_INITIAL[advisory.severity] || ""}
            </span>
            <a class="mono" href="${escapeHtml(advisory.source_url || "#")}"
                target="_blank" rel="noopener">${escapeHtml(advisory.id)}</a>
            <span class="pill">${escapeHtml(advisory.source || "source unknown")}</span>
            ${advisory.minimum_fix
                ? `<span class="muted">fixed in ${escapeHtml(advisory.minimum_fix)}</span>`
                : ""}
            ${advisory.source_modified_at
                ? `<div class="row-meta">Source updated ${escapeHtml(formatDateTime(advisory.source_modified_at))}</div>`
                : ""}
            ${advisory.aliases && advisory.aliases.length
                ? `<div class="row-meta">Aliases: ${escapeHtml(advisory.aliases.join(", "))}</div>`
                : ""}
        </div>
    `;
}


function usageMarkup(usage) {
    const detected = usage.detected_version || "not detected";
    const declared = usage.declared_spec ? ` · declared ${escapeHtml(usage.declared_spec)}` : "";
    const dependencyPath = usage.dependency_path && usage.dependency_path !== "unknown"
        ? ` · path ${escapeHtml(usage.dependency_path)}`
        : " · dependency path unavailable";
    const lag = usage.behind.major
        ? ` · ${Number(usage.behind.major)} major behind`
        : usage.behind.minor
            ? ` · ${Number(usage.behind.minor)} minor behind`
            : usage.behind.patch
                ? ` · ${Number(usage.behind.patch)} patch behind`
                : "";
    const policy = usage.license_policy || {};
    const provenance = usage.license_provenance || {};
    const sourceDate = provenance.observed_at || provenance.checked_at || "";

    return `
        <div>
            <a href="${escapeHtml(healthLink(usage.system_id))}">${escapeHtml(usage.system)}</a>
            <span class="row-meta mono">
                ${escapeHtml(detected)}${declared}
                · ${usage.direct ? "direct" : "transitive"} · ${escapeHtml(usage.scope || "scope unknown")} · ${escapeHtml(usage.reachability || "reachability unknown")}${escapeHtml(lag)}
            </span>
            <span class="row-meta">Source: ${escapeHtml(usage.manifest || "manifest unavailable")}${usage.line ? `:${Number(usage.line)}` : ""}${dependencyPath} · Scan: ${escapeHtml(formatDate(usage.scan_date))}</span>
            <span class="row-meta">Advisories: ${escapeHtml(usage.advisory_status || "unknown")} · checked ${escapeHtml(usage.advisory_checked_at ? formatDateTime(usage.advisory_checked_at) : "date unavailable")} · record updated ${escapeHtml(usage.advisory_latest_record_modified_at ? formatDateTime(usage.advisory_latest_record_modified_at) : "unknown")}</span>
            ${(usage.advisory_details || []).map(advisory => `<span class="row-meta">${escapeHtml(advisory.id)} · fixed in ${escapeHtml(advisory.minimum_fix || "unknown")}</span>`).join("")}
            <span class="row-meta">Licence: ${escapeHtml(usage.license_spdx || "unknown")} · ${escapeHtml(usage.license_category || "unknown")} · ${escapeHtml(provenance.source || "source unavailable")}${sourceDate ? ` · observed ${escapeHtml(formatDateTime(sourceDate))}` : ""} · policy ${escapeHtml(policy.status || "unknown")}</span>
        </div>
    `;
}


function libraryRow(library) {
    return `
        <tr class="row-${escapeHtml(library.severity || "low")}">
            <td data-label="Library">
                <div>
                    <span class="row-title">${escapeHtml(library.name)}</span>
                    <div class="row-meta">${escapeHtml(library.ecosystem)}</div>
                </div>
            </td>
            <td data-label="Systems">
                <div class="usage-list">${library.usages.map(usageMarkup).join("")}</div>
            </td>
            <td data-label="Advisories">
                ${library.advisories.length
                    ? library.advisories.map(advisoryMarkup).join("")
                    : '<span class="muted">None known</span>'}
            </td>
            <td data-label="Latest"><span class="mono version">${escapeHtml(library.latest || "-")}</span></td>
            <td data-label="Update status"><span class="pill">${escapeHtml(titleCase(library.update_status || "unknown"))}</span>
                <div class="row-meta">${Number(library.major_behind || 0)} major behind</div>
            </td>
            <td data-label="Licence">
                <div>
                    ${escapeHtml(library.license || "-")}
                    <div class="row-meta">
                        ${escapeHtml(library.license_category)}
                        ${library.license_risk ? '<span class="pill">licence risk</span>' : ""}
                        ${Number(library.license_unknown_usages || 0) ? `<div class="row-meta">${Number(library.license_unknown_usages)} usage(s) have unknown licence metadata</div>` : ""}
                    </div>
                </div>
            </td>
        </tr>
    `;
}


function systemRow(system) {
    return `
        <tr class="row-${escapeHtml(system.severity || "low")}">
            <td data-label="System">
                <a class="row-title" href="${escapeHtml(healthLink(system.id))}">
                    ${escapeHtml(system.name)}
                </a>
                <div class="row-meta">${escapeHtml(system.platform || "Unknown platform")} · ${escapeHtml(formatDate(system.scan_date))}</div>
            </td>
            <td data-label="Rating">
                ${system.rating === null || system.rating === undefined
                    ? '<span class="muted">-</span>'
                    : ratingMarkup(system.rating)}
            </td>
            <td data-label="Libraries">
                ${Number(system.dependencies)}
                <div class="row-meta">${Number(system.direct)} direct</div>
            </td>
            <td data-label="Vulnerable">${Number(system.vulnerable)}</td>
            <td data-label="Major behind">${Number(system.major_behind)}</td>
            <td data-label="Licence risk">${Number(system.license_risk)}</td>
            <td data-label="Policy violations">${Number(system.license_policy_violations || 0)}
                <div class="row-meta">${Number(system.license_policy_reviews || 0)} review required</div>
                <div class="row-meta">${Number(system.license_policy_exceptions || 0)} exceptions</div>
            </td>
            <td data-label="Libyears">
                ${system.libyears === null || system.libyears === undefined
                    ? "-"
                    : escapeHtml(Number(system.libyears).toFixed(1))}
            </td>
            <td data-label="Inventory">
                <span class="pill">${escapeHtml(titleCase(String(system.component_inventory_status || "unknown").replaceAll("_", " ")))}</span>
                <div class="row-meta">${escapeHtml(system.component_inventory_note || "Package inventory available for this scan.")}</div>
            </td>
            <td data-label="Advisory source">
                <span class="pill">${escapeHtml(titleCase(String(system.advisory_status || "unknown").replaceAll("_", " ")))}</span>
                <div class="row-meta">Checked: ${escapeHtml(system.advisory_checked_at ? formatDateTime(system.advisory_checked_at) : "No check recorded")}</div>
                <div class="row-meta">Updated: ${escapeHtml(system.advisory_latest_record_modified_at ? formatDateTime(system.advisory_latest_record_modified_at) : "Unknown")}</div>
            </td>
        </tr>
    `;
}


function tableMarkup(headers, bodyId) {
    return `
        <div class="table-wrap">
            <table class="data">
                <thead><tr>${headers.map(
                    header => `<th>${escapeHtml(header)}</th>`
                ).join("")}</tr></thead>
                <tbody id="${bodyId}"></tbody>
            </table>
        </div>
    `;
}


function libraryCsvRows(libraries) {
    return [
        ["Library", "Ecosystem", "System", "System key", "Scan ID", "Scan date", "Manifest", "Line", "Detected version", "Declared spec", "Dependency path", "Version", "Direct", "Scope", "Reachability", "Update status", "Major behind", "Minor behind", "Patch behind", "Advisory IDs", "Advisory severities", "Advisory fixed versions", "Advisory sources", "Advisory source URLs", "Advisory source modified at", "Advisory source status", "Advisory checked at", "Advisory record modified at", "Latest release", "Licence", "Licence category", "Usage licence", "Usage licence category", "Licence source", "Licence observed at", "Policy status"],
        ...libraries.flatMap(library => library.usages.map(usage => {
            const details = usage.advisory_details || [];
            return [
                library.name,
                library.ecosystem,
                usage.system,
                usage.system_key,
                usage.scan_id,
                usage.scan_date,
                usage.manifest,
                usage.line,
                usage.detected_version,
                usage.declared_spec,
                usage.dependency_path,
                usage.version,
                usage.direct ? "yes" : "no",
                usage.scope,
                usage.reachability,
                usage.update_status,
                usage.behind.major,
                usage.behind.minor,
                usage.behind.patch,
                usage.advisories.join(" "),
                details.map(item => item.severity).join(" "),
                details.map(item => item.minimum_fix).join(" "),
                details.map(item => item.source).join(" "),
                details.map(item => item.source_url).join(" "),
                details.map(item => item.source_modified_at).join(" "),
                usage.advisory_status,
                usage.advisory_checked_at,
                usage.advisory_latest_record_modified_at,
                library.latest,
                library.license,
                library.license_category,
                usage.license_spdx,
                usage.license_category,
                (usage.license_provenance || {}).source || "",
                (usage.license_provenance || {}).observed_at || (usage.license_provenance || {}).checked_at || "",
                usage.license_policy.status,
            ];
        })),
    ];
}


function _libraryLag(library) {
    return library.usages.reduce(
        (total, usage) => total + usage.behind.major + usage.behind.minor + usage.behind.patch,
        0
    );
}


function _matchesLibrarySearch(library, term) {
    return !term
        || library.name.toLowerCase().includes(term)
        || (library.aliases || []).some(alias => alias.toLowerCase().includes(term))
        || library.advisories.some(advisory => advisory.id.toLowerCase().includes(term));
}


function _matchesLibraryMetadata(library, filters) {
    return filters.risk[1](library)
        && (!filters.ecosystem || library.ecosystem === filters.ecosystem)
        && (!filters.severity || (library.severity || "unknown") === filters.severity)
        && (!filters.licence || library.license_category === filters.licence)
        && (!filters.update || library.update_status === filters.update);
}


function _matchesLibraryScope(library, systemId) {
    return !systemId || library.usages.some(usage => usage.system_id === systemId);
}


function matchingLibraries() {
    const filters = {
        term: document.getElementById("librarySearch").value.trim().toLowerCase(),
        risk: LIBRARY_FILTERS[document.getElementById("libraryFilter").value] || LIBRARY_FILTERS.all,
        ecosystem: document.getElementById("libraryEcosystem").value,
        severity: document.getElementById("librarySeverity").value,
        licence: document.getElementById("libraryLicence").value,
        update: document.getElementById("libraryUpdate").value,
        systemId: document.getElementById("librarySystem").value,
    };
    const matching = overview.libraries.filter(library =>
        _matchesLibraryMetadata(library, filters)
        && _matchesLibraryScope(library, filters.systemId)
        && _matchesLibrarySearch(library, filters.term)
    ).map(library => {
        const usages = filters.systemId
            ? library.usages.filter(usage => usage.system_id === filters.systemId)
            : library.usages;
        return { ...library, usages, systems: new Set(usages.map(usage => usage.system_id)).size };
    });
    const sort = document.getElementById("librarySort").value;
    const byName = (left, right) => left.name.localeCompare(right.name);
    if (sort === "name") matching.sort(byName);
    if (sort === "systems") matching.sort((left, right) => right.systems - left.systems || byName(left, right));
    if (sort === "lag") matching.sort((left, right) => _libraryLag(right) - _libraryLag(left) || byName(left, right));
    if (sort === "severity") matching.sort((left, right) =>
        (LIBRARY_SEVERITY_ORDER[right.severity] || 0) - (LIBRARY_SEVERITY_ORDER[left.severity] || 0) || byName(left, right)
    );
    return matching;
}


function paintLibraries() {
    const matching = matchingLibraries();
    const empty = overview.libraries.length
        ? "No library matches the selected filters."
        : "No package dependency inventory was supplied by these systems.";

    document.getElementById("libraryRows").innerHTML = matching.length
        ? matching.map(libraryRow).join("")
        : `<tr><td colspan="6" class="empty">${escapeHtml(empty)}</td></tr>`;
}


function paintSystems() {
    const term = document.getElementById("systemSearch").value.trim().toLowerCase();
    const selectedSystem = document.getElementById("librarySystem").value;
    const matching = overview.systems.filter(
        system => (!selectedSystem || system.id === selectedSystem)
            && (!term
                || system.name.toLowerCase().includes(term)
                || String(system.platform || "").toLowerCase().includes(term))
    );

    document.getElementById("systemRows").innerHTML = matching.length
        ? matching.map(systemRow).join("")
        : '<tr><td colspan="10" class="empty">No system matches this search.</td></tr>';
}


function supplyChainRow(item) {
    const finding = item.finding;
    const evidence = finding.evidence || {};
    const confidence = finding.confidence || "unknown";
    const packageName = evidence.package || item.package || "Unknown package";
    const source = Object.values(evidence.metadata_sources || {}).filter(Boolean).join(" · ") || "Source unavailable";
    const detail = finding.id
        ? `/finding-detail.html?application=${encodeURIComponent(item.systemId)}&finding=${encodeURIComponent(finding.id)}`
        : healthLink(item.systemId);

    return `
        <tr>
            <td data-label="System"><a href="${escapeHtml(healthLink(item.systemId))}">${escapeHtml(item.systemName)}</a></td>
            <td data-label="Package"><strong>${escapeHtml(packageName)}</strong><div class="row-meta">${escapeHtml(evidence.ecosystem || "Unknown ecosystem")}</div></td>
            <td data-label="Signal"><a href="${escapeHtml(detail)}">${escapeHtml(finding.title || finding.rule_id || "Supply-chain signal")}</a><div class="row-meta mono">${escapeHtml(finding.rule_id || "")}</div></td>
            <td data-label="Severity"><span class="pill">${escapeHtml(titleCase(finding.severity || "low"))}</span></td>
            <td data-label="Confidence"><span class="pill">${escapeHtml(titleCase(confidence))}</span></td>
            <td data-label="Evidence source"><span class="row-meta">${escapeHtml(source)}</span><div class="row-meta">Observed ${escapeHtml(evidence.observed_at || "date unavailable")}</div></td>
        </tr>
    `;
}


function matchingSupplyChainFindings() {
    const term = document.getElementById("supplyChainSearch").value.trim().toLowerCase();
    const ecosystem = document.getElementById("supplyChainEcosystem").value;
    const signal = document.getElementById("supplyChainSignal").value;
    const selectedSystem = document.getElementById("librarySystem").value;

    return supplyChainFindings.filter(item => {
        const finding = item.finding;
        const evidence = finding.evidence || {};
        const text = [item.systemName, evidence.package, evidence.ecosystem, finding.title, finding.rule_id]
            .join(" ").toLowerCase();
        return (!selectedSystem || item.systemId === selectedSystem)
            && (!term || text.includes(term))
            && (!ecosystem || String(evidence.ecosystem || "").toLowerCase() === ecosystem)
            && (!signal || finding.rule_id === signal);
    });
}


function paintSupplyChainFindings() {
    const matching = matchingSupplyChainFindings();
    document.getElementById("supplyChainRows").innerHTML = matching.length
        ? matching.map(supplyChainRow).join("")
        : '<tr><td colspan="6" class="empty">No supply-chain signals match these filters.</td></tr>';
}


function supplyChainCard() {
    const ecosystems = [...new Set(supplyChainFindings
        .map(item => String((item.finding.evidence || {}).ecosystem || "").toLowerCase())
        .filter(Boolean))].sort();
    const rules = [...new Set(supplyChainFindings
        .map(item => item.finding.rule_id)
        .filter(Boolean))].sort();
    return `
        <section class="card">
            <div class="card__head">
                <h2>Supply-chain risk</h2>
                <div class="toolbar">
                    <input id="supplyChainSearch" type="search" placeholder="Search package, system or signal" aria-label="Search supply-chain findings">
                    <select id="supplyChainEcosystem" aria-label="Filter by ecosystem">
                        <option value="">All ecosystems</option>
                        ${ecosystems.map(value => `<option value="${escapeHtml(value)}">${escapeHtml(value)}</option>`).join("")}
                    </select>
                    <select id="supplyChainSignal" aria-label="Filter by signal">
                        <option value="">All signals</option>
                        ${rules.map(value => `<option value="${escapeHtml(value)}">${escapeHtml(value)}</option>`).join("")}
                    </select>
                </div>
            </div>
            <p class="card__subtitle">Heuristic indicators are evidence-based risk signals, not proof of malicious activity. Open a signal to inspect its finding details.</p>
            ${tableMarkup(["System", "Package", "Signal", "Severity", "Confidence", "Evidence source"], "supplyChainRows")}
        </section>
    `;
}


function librariesCard() {
    const options = Object.entries(LIBRARY_FILTERS).map(
        ([value, [label]]) => `<option value="${value}">${escapeHtml(label)}</option>`
    ).join("");
    const ecosystems = [...new Set(overview.libraries.map(library => library.ecosystem).filter(Boolean))].sort();
    const licences = [...new Set(overview.libraries.map(library => library.license_category || "unknown"))].sort();
    const systems = overview.systems.map(system => (
        `<option value="${escapeHtml(system.id)}">${escapeHtml(system.name)}</option>`
    )).join("");

    return `
        <section class="card">
            <div class="card__head">
                <h2>Libraries</h2>
                <div class="toolbar">
                    <input type="search" id="librarySearch" placeholder="Search package or advisory" aria-label="Search package or advisory">
                    <select id="libraryFilter" aria-label="Filter library risk">${options}</select>
                    <select id="librarySystem" aria-label="Filter by system"><option value="">All systems</option>${systems}</select>
                    <select id="libraryEcosystem" aria-label="Filter by ecosystem">
                        <option value="">All ecosystems</option>
                        ${ecosystems.map(value => `<option value="${escapeHtml(value)}">${escapeHtml(value)}</option>`).join("")}
                    </select>
                    <select id="librarySeverity" aria-label="Filter by severity">
                        <option value="">All severities</option>
                        ${["critical", "high", "medium", "low", "informational", "unknown"].map(value => `<option value="${value}">${escapeHtml(titleCase(value))}</option>`).join("")}
                    </select>
                    <select id="libraryLicence" aria-label="Filter by licence">
                        <option value="">All licences</option>
                        ${licences.map(value => `<option value="${escapeHtml(value)}">${escapeHtml(titleCase(value.replaceAll("-", " ")))}</option>`).join("")}
                    </select>
                    <select id="libraryUpdate" aria-label="Filter by update status">
                        <option value="">All update statuses</option>
                        <option value="behind">Behind</option>
                        <option value="current">Current</option>
                        <option value="unknown">Unknown</option>
                    </select>
                    <select id="librarySort" aria-label="Sort libraries">
                        <option value="severity">Sort: severity</option>
                        <option value="systems">Sort: affected systems</option>
                        <option value="lag">Sort: upgrade lag</option>
                        <option value="name">Sort: name</option>
                    </select>
                    <button class="chip" id="exportLibraries" type="button">Export as CSV</button>
                </div>
            </div>
            <p class="card__subtitle">
                Duplicate packages are grouped by ecosystem and normalized package identity. Select a system to scope both rows and CSV to that system; unknown metadata remains explicit.
            </p>
            ${tableMarkup(["Library", "Systems", "Advisories", "Latest", "Update status", "Licence"], "libraryRows")}
        </section>
    `;
}


async function loadLicensePolicyEditor() {
    const status = document.getElementById("licensePolicyStatus");
    const editor = document.getElementById("licensePolicyEditor");
    const history = document.getElementById("licensePolicyHistory");
    if (!status || !editor || !history) return;
    try {
        const result = await getJson("/api/portfolio/license-policy");
        editor.value = JSON.stringify(result.policy, null, 2);
        history.innerHTML = (result.history || []).slice(-8).reverse().map(entry => (
            `<li><strong>${escapeHtml(entry.actor || "unknown")}</strong> · ${escapeHtml(entry.changed_at || "")}
             <div class="row-meta">${Number(entry.rules || 0)} rules · ${Number(entry.exceptions || 0)} exceptions · ${escapeHtml(String(entry.new_hash || "").slice(0, 12))}</div></li>`
        )).join("") || "<li>No policy changes recorded yet.</li>";
        status.textContent = result.can_edit ? "Portfolio policy loaded. Changes are audited and re-evaluate stored systems." : "Read-only policy access.";
    } catch (error) {
        status.textContent = error.message || "Sign in with GitHub to view or edit the portfolio policy.";
    }
}

async function saveLicensePolicyEditor() {
    const status = document.getElementById("licensePolicyStatus");
    const editor = document.getElementById("licensePolicyEditor");
    const button = document.getElementById("saveLicensePolicy");
    if (!status || !editor || !button) return;
    let policy;
    try {
        policy = JSON.parse(editor.value);
    } catch {
        status.textContent = "Policy JSON is invalid. Correct it before saving.";
        return;
    }
    button.disabled = true;
    status.textContent = "Saving policy and re-evaluating repository systems…";
    try {
        const response = await fetch("/api/portfolio/license-policy", {
            method: "PUT",
            credentials: "same-origin",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify(policy),
        });
        const result = await response.json();
        if (!response.ok || !result.success) throw new Error(result.error || "Policy update failed.");
        status.textContent = `Saved. Re-evaluated ${Number(result.reevaluated_systems || 0)} repository systems.`;
        await loadLicensePolicyEditor();
        overview = await getJson("/api/portfolio/open-source");
        paintLibraries();
        paintSystems();
    } catch (error) {
        status.textContent = error.message || "Policy update failed.";
    } finally {
        button.disabled = false;
    }
}


function render() {
    const totals = overview.totals;

    view.innerHTML = `
        ${openSourceHeading()}
        <div class="kpi-grid">
            ${kpi("Libraries", totals.libraries, `in ${totals.systems} systems`, "span-3")}
            ${kpi("Vulnerable", totals.vulnerable, "libraries with advisories", "span-3")}
            ${kpi("Outdated", totals.major_behind, "major versions behind", "span-3")}
            ${kpi("Licence risk", totals.license_risk, "copyleft or non-commercial", "span-3")}
            ${kpi("Policy violations", totals.license_policy_violations, "dependencies denied by policy", "span-3")}
            ${kpi("Review required", totals.license_policy_reviews, "dependencies needing legal review", "span-3")}
            ${kpi("Exceptions", totals.license_policy_exceptions, "time-bound approvals", "span-3")}
            ${kpi("Advisory gaps", totals.advisory_incomplete, "systems with incomplete OSV coverage", "span-3")}
            ${kpi("Inventory gaps", totals.inventory_unavailable, "systems with partial or missing package metadata", "span-3")}
        </div>

        ${supplyChainCard()}

        <section class="card" id="licensePolicyManagement">
            <div class="card__header">
                <div>
                    <h2>Licence policy management</h2>
                    <p class="card__subtitle">Configure portfolio, system, repository and package rules. Active exceptions require an owner, rationale and expiry.</p>
                </div>
                <button class="btn btn-secondary" id="reloadLicensePolicy" type="button">Reload policy</button>
            </div>
            <label for="licensePolicyEditor">Policy JSON</label>
            <textarea id="licensePolicyEditor" rows="14" spellcheck="false" class="form-control" aria-label="Licence policy JSON"></textarea>
            <div class="button-row">
                <button class="btn btn-primary" id="saveLicensePolicy" type="button">Save policy</button>
                <span class="muted" id="licensePolicyStatus" role="status">Loading policy…</span>
            </div>
            <details>
                <summary>Policy change history</summary>
                <ol id="licensePolicyHistory" class="activity-list"></ol>
            </details>
            <p class="row-meta">See <a href="https://github.com/FABRICADO08/secguard/blob/main/docs/security/license-compliance.md" target="_blank" rel="noopener">licence policy guidance</a> for scopes, SPDX handling and exception rules.</p>
        </section>

        ${librariesCard()}

        <section class="card">
            ${systemsCardHeader("")}
            ${tableMarkup(
                ["System", "Open source rating", "Libraries", "Vulnerable", "Major behind", "Licence risk", "Policy violations", "Libyears", "Inventory", "Advisory source"],
                "systemRows"
            )}
        </section>
    `;

    document.getElementById("supplyChainSearch").addEventListener("input", paintSupplyChainFindings);
    document.getElementById("reloadLicensePolicy").addEventListener("click", loadLicensePolicyEditor);
    document.getElementById("saveLicensePolicy").addEventListener("click", saveLicensePolicyEditor);
    document.getElementById("supplyChainEcosystem").addEventListener("change", paintSupplyChainFindings);
    document.getElementById("supplyChainSignal").addEventListener("change", paintSupplyChainFindings);
    document.getElementById("librarySearch").addEventListener("input", paintLibraries);
    for (const id of ["libraryFilter", "librarySystem", "libraryEcosystem", "librarySeverity", "libraryLicence", "libraryUpdate", "librarySort"]) {
        document.getElementById(id).addEventListener("change", paintLibraries);
    }
    document.getElementById("librarySystem").addEventListener("change", () => {
        paintSystems();
        paintSupplyChainFindings();
    });
    const requestedSystem = new URLSearchParams(window.location.search).get("application");
    if (requestedSystem && overview.systems.some(system => system.id === requestedSystem)) {
        document.getElementById("librarySystem").value = requestedSystem;
    }
    document.getElementById("systemSearch").addEventListener("input", paintSystems);

    wireCsvExport(
        "exportLibraries",
        "secguard-open-source.csv",
        () => libraryCsvRows(matchingLibraries())
    );

    paintSupplyChainFindings();
    paintLibraries();
    paintSystems();
    loadLicensePolicyEditor();
}


async function load() {
    showLoading(view, "open-source health");

    try {
        overview = await getJson("/api/portfolio/open-source");
        const supplyChainResults = await Promise.all(overview.systems.map(async system => {
            try {
                const result = await getJson(`/api/applications/${encodeURIComponent(system.id)}/supply-chain`);
                return (result.findings || []).map(finding => ({
                    systemId: system.id,
                    systemName: system.name,
                    finding,
                }));
            } catch (error) {
                return [];
            }
        }));
        supplyChainFindings = supplyChainResults.flat();

        if (!overview.systems.length) {
            view.innerHTML = emptyOpenSource();

            return;
        }

        render();
    } catch (error) {
        renderLoadError(view, error, "Could not load open-source health.");
    }
}


load();
