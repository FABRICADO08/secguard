/*
|--------------------------------------------------------------------------
| Findings list / group details
|--------------------------------------------------------------------------
| Without ?group= this is the full findings list for a system; with it the
| page drills into one group of the chosen grouping.
*/

const applicationId = currentApplicationId();

rememberApplication(applicationId);

const groupName = queryParameter("group") || "";

const grouping = Object.hasOwn(GROUPINGS, queryParameter("grouping"))
    ? queryParameter("grouping")
    : "owasp";

const view = renderFindingPage(applicationId, [
    { text: groupName || "All findings" },
]);

const FILTER_KEYS = ["severity", "category", "platform", "status"];
const FINDINGS_PAGE_SIZES = [25, 50, 100];

function findingsPageSize() {
    const requested = Number(queryParameter("page_size") || 25);
    return FINDINGS_PAGE_SIZES.includes(requested) ? requested : 25;
}

function findingsPage() {
    const requested = Number(queryParameter("page") || 1);
    return Number.isInteger(requested) && requested > 0 ? requested : 1;
}


function filterValue(finding, key) {
    return key === "status"
        ? String((finding.workflow || {}).status || "open")
        : String(finding[key] || "");
}


function filtersFromLocation() {
    const filters = {};

    FILTER_KEYS.forEach(key => {
        const value = queryParameter(key);

        if (value) {
            filters[key] = value;
        }
    });

    return filters;
}


function findingRow(finding) {
    const link =
        `/finding-detail.html?application=${
            encodeURIComponent(applicationId)
        }&finding=${encodeURIComponent(finding.id || "")}`;

    return `
        <tr class="row-${escapeHtml(finding.severity)}">

            <td data-label="Type">
                <a class="row-title" href="${link}">
                    ${escapeHtml(finding.title)}
                </a>
                <div class="row-meta">
                    Rule: ${escapeHtml(finding.rule_id)}
                    · Category: ${escapeHtml(finding.category)}
                </div>
                <div class="row-meta">
                    ${escapeHtml(finding.owasp || "Unclassified")}
                </div>
            </td>

            <td data-label="Location">
                <span class="mono">
                    ${escapeHtml(finding.location || "-")}
                </span>
            </td>

            <td data-label="Risk">${riskChip(finding)}</td>

            <td data-label="Status">${workflowChip(finding)}</td>

            <td data-label="Finding age">
                ${escapeHtml(findingAge(finding.detected_at))}
            </td>

            <td data-label="Confidence">
                <span class="pill">
                    ${escapeHtml(finding.confidence || "-")}
                </span>
            </td>

            <td data-label="Platform">
                <span class="pill">
                    ${escapeHtml(platformLabel(finding.platform))}
                </span>
            </td>

        </tr>
    `;
}


function optionLabel(key, value) {
    if (key === "platform") {
        return platformLabel(value);
    }

    return key === "status" ? WORKFLOW_STATUSES[value] || value : titleCase(value);
}


function optionsFor(findings, key, selected) {
    const values = [
        ...new Set(
            findings
                .map(finding => filterValue(finding, key))
                .filter(Boolean)
        ),
    ].sort();

    return [
        `<option value="">All</option>`,
        ...values.map(
            value => `
                <option
                    value="${escapeHtml(value)}"
                    ${value === selected ? "selected" : ""}
                >${escapeHtml(optionLabel(key, value))}</option>
            `
        ),
    ].join("");
}


function render(findings) {
    const filters = filtersFromLocation();

    const scoped = groupName
        ? findings.filter(
            finding => GROUPINGS[grouping].of(finding) === groupName
        )
        : findings;

    const visible = sortFindings(
        scoped.filter(finding =>
            FILTER_KEYS.every(
                key =>
                    !filters[key] ||
                    filterValue(finding, key).toLowerCase() ===
                        filters[key].toLowerCase()
            )
        )
    );
    const pageSize = findingsPageSize();
    const pageCount = Math.max(1, Math.ceil(visible.length / pageSize));
    const currentPage = Math.min(findingsPage(), pageCount);
    const firstRow = visible.length ? (currentPage - 1) * pageSize + 1 : 0;
    const lastRow = Math.min(currentPage * pageSize, visible.length);
    const pageFindings = visible.slice(firstRow - 1, lastRow);

    view.innerHTML = `
        ${pageHeading("SYSTEM / FINDINGS", "Findings", "Filter and investigate the findings for this system.")}
        <section class="card">

            <div class="card__head">
                <h2>
                    ${escapeHtml(groupName || "All findings")}
                </h2>
                <div class="toolbar">
                    <div class="field">
                        <label for="severity">Severity</label>
                        <select id="severity" data-filter="severity">
                            ${optionsFor(
                                scoped,
                                "severity",
                                filters.severity
                            )}
                        </select>
                    </div>
                    <div class="field">
                        <label for="category">Category</label>
                        <select id="category" data-filter="category">
                            ${optionsFor(
                                scoped,
                                "category",
                                filters.category
                            )}
                        </select>
                    </div>
                    <div class="field">
                        <label for="platform">Platform</label>
                        <select id="platform" data-filter="platform">
                            ${optionsFor(
                                scoped,
                                "platform",
                                filters.platform
                            )}
                        </select>
                    </div>
                    <div class="field">
                        <label for="status">Status</label>
                        <select id="status" data-filter="status">
                            ${optionsFor(
                                scoped,
                                "status",
                                filters.status
                            )}
                        </select>
                    </div>
                    <button class="chip" id="exportCsv" type="button">
                        Export as CSV
                    </button>
                </div>
            </div>

            <p class="muted" id="findingsRange" role="status" aria-live="polite">
                Showing ${firstRow}-${lastRow} of ${visible.length} matching findings (${scoped.length} in this group).
            </p>

            <div class="table-wrap">
                <table class="data" aria-describedby="findingsRange">
                    <thead>
                        <tr>
                            <th>Type</th>
                            <th>Location</th>
                            <th>Risk</th>
                            <th>Status</th>
                            <th>Finding age</th>
                            <th>Confidence</th>
                            <th>Platform</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${visible.length
                            ? pageFindings.map(findingRow).join("")
                            : `
                                <tr>
                                    <td colspan="7" class="empty">
                                        No finding matches these filters.
                                    </td>
                                </tr>
                            `}
                    </tbody>
                </table>
            </div>
            <div class="table-footer">
                <nav class="pagination" aria-label="Findings pagination">
                    <label for="findingsPageSize">Rows per page</label>
                    <select id="findingsPageSize" aria-label="Rows per page">
                        ${FINDINGS_PAGE_SIZES.map(size => `<option value="${size}" ${size === pageSize ? "selected" : ""}>${size}</option>`).join("")}
                    </select>
                    <button class="button button--ghost" type="button" data-page="1" aria-label="First page" ${currentPage === 1 ? "disabled" : ""}>First</button>
                    <button class="button button--ghost" type="button" data-page="${currentPage - 1}" aria-label="Previous page" ${currentPage === 1 ? "disabled" : ""}>Previous</button>
                    <span aria-live="polite">Page ${currentPage} of ${pageCount}</span>
                    <button class="button button--ghost" type="button" data-page="${currentPage + 1}" aria-label="Next page" ${currentPage === pageCount ? "disabled" : ""}>Next</button>
                    <button class="button button--ghost" type="button" data-page="${pageCount}" aria-label="Last page" ${currentPage === pageCount ? "disabled" : ""}>Last</button>
                </nav>
            </div>

        </section>
    `;

    view.querySelectorAll("[data-page]").forEach(button => {
        button.addEventListener("click", () => {
            const parameters = new URLSearchParams(window.location.search);
            parameters.set("page", button.dataset.page);
            parameters.set("page_size", String(pageSize));
            navigateWithParameters(parameters, applicationId);
        });
    });
    document.getElementById("findingsPageSize").addEventListener("change", event => {
        const parameters = new URLSearchParams(window.location.search);
        parameters.set("page_size", event.target.value);
        parameters.delete("page");
        navigateWithParameters(parameters, applicationId);
    });

    view.querySelectorAll("[data-filter]").forEach(select => {
        select.addEventListener("change", () => {
            const parameters = new URLSearchParams(
                window.location.search
            );

            if (select.value) {
                parameters.set(select.dataset.filter, select.value);
            } else {
                parameters.delete(select.dataset.filter);
            }
            parameters.delete("page");

            navigateWithParameters(parameters, applicationId);
        });
    });

    wireCsvExport("exportCsv", "secguard-findings.csv", () =>
        findingsCsvRows(visible, [
            "rule", "title", "severity", "risk", "category", "owasp", "cwe",
            "location", "confidence", "platform", "detectedAt",
        ])
    );
}


async function load() {
    if (!requireApplication(view, applicationId)) {
        return;
    }

    showLoading(view, "findings");

    try {
        const payload = await getJson(
            `/api/applications/${encodeURIComponent(
                applicationId
            )}/findings`
        );

        render(payload.findings || []);
    } catch (error) {
        renderLoadError(view, error, "Could not load findings.");
    }
}


load();
