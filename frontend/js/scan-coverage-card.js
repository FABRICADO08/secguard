/* global escapeHtml, table */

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
    const source = coverage.source_security || {};
    const traversal = source.repository_traversal || coverage.repository_traversal || {};
    const sourceErrors = source.source_analysis_errors || [];
    const skippedPaths = source.skipped_paths || [];
    const excludedDirectories = traversal.excluded_directories || [];
    const excludedFiles = traversal.excluded_files || [];
    const mendixTotal = Number(coverage.mendix_projects || 0);
    const mendixCoverageMetrics = mendixTotal
        ? `<dt>Mendix project exports</dt><dd>${Number(coverage.mendix_projects_exported ?? coverage.mendix_projects_analyzed ?? 0)} / ${mendixTotal}</dd>
           <dt>Mendix projects with complete model coverage</dt><dd>${Number(coverage.mendix_projects_fully_covered || 0)}</dd>
           <dt>Mendix projects with partial model coverage</dt><dd>${Number(coverage.mendix_projects_partial_model_coverage || 0)}</dd>
           <dt>Mendix projects with unknown coverage</dt><dd>${Number(coverage.mendix_projects_coverage_unknown || 0)}</dd>`
        : "";
    const sourceMetrics = source.source_files_eligible !== undefined
        ? `
            <dt>Source files analysed</dt><dd>${Number(source.source_files_analysed || 0)} / ${Number(source.source_files_eligible || 0)}</dd>
            <dt>Source files not applicable</dt><dd>${Number(source.source_files_not_applicable || 0)}</dd>
            <dt>Source files skipped</dt><dd>${Number(source.source_files_skipped ?? source.files_skipped ?? 0)}</dd>
            <dt>Source files not accounted for</dt><dd>${Math.max(0, Number(source.source_files_eligible || 0) - Number(source.source_files_analysed || 0) - Number(source.source_files_skipped || 0))}</dd>
            <dt>Source analysis errors</dt><dd>${sourceErrors.length + Number(source.source_analysis_errors_omitted || 0)}</dd>
            <dt>MPK archive members</dt><dd>${Number(source.archive_members_scanned || 0)} scanned · ${Number(source.archive_files_skipped || 0)} skipped</dd>
            <dt>Repository files visited</dt><dd>${Number(traversal.files_visited || 0)}</dd>
            <dt>Policy exclusions</dt><dd>${excludedDirectories.length} directories · ${excludedFiles.length} symlink files</dd>
        `
        : "";
    const sourceDetails = skippedPaths.length || sourceErrors.length || excludedDirectories.length || excludedFiles.length
        ? `<details class="coverage-input-details">
            <summary>Source input details</summary>
            ${skippedPaths.length ? `<h4>Skipped paths</h4><ul>${skippedPaths.map(path => `<li class="mono">${escapeHtml(path)}</li>`).join("")}</ul>` : ""}
            ${sourceErrors.length ? `<h4>Input errors</h4><ul>${sourceErrors.map(item => `<li><span class="mono">${escapeHtml(item.path || "")}</span> · ${escapeHtml(item.error || "Error")}</li>`).join("")}</ul>` : ""}
            ${excludedDirectories.length || excludedFiles.length ? `<h4>Traversal exclusions</h4><ul>${[...excludedDirectories, ...excludedFiles].slice(0, 100).map(item => `<li><span class="mono">${escapeHtml(item.path || "")}</span> · ${escapeHtml(item.reason || "excluded")}</li>`).join("")}</ul>` : ""}
        </details>`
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
                <span class="pill ${["completed", "complete", "analyzed", "success"].includes(String(scan.status || "").toLowerCase()) ? "pill--met" : "pill--missed"}">${escapeHtml(scan.status || "unknown")}</span>
            </div>
            <dl class="pairs">
                <dt>Dependencies discovered</dt><dd>${Number(coverage.dependencies || 0)}</dd>
                <dt>Versioned dependencies</dt><dd>${Number(coverage.versioned_dependencies || 0)}</dd>
                <dt>Advisory source</dt><dd>${escapeHtml(coverage.advisory_source || "OSV")} · ${escapeHtml(coverage.advisory_status || "unknown")}</dd>
                <dt>Unsupported manifests</dt><dd>${Number(coverage.unsupported_manifests || 0)}</dd>
                ${sourceMetrics}
                ${mendixCoverageMetrics}
                <dt>Git-history secrets</dt><dd>${escapeHtml(history.status || "unknown")} · ${Number(history.commits_scanned || 0)} / ${Number(history.commit_limit || 0)} commits</dd>
                <dt>Provider / trigger</dt><dd>${escapeHtml(provenance.provider || "-")} · ${escapeHtml(provenance.trigger || "-")}</dd>
                <dt>Commit / ref</dt><dd class="mono">${escapeHtml(provenance.commit || "-")} · ${escapeHtml(provenance.ref || "-")}</dd>
            </dl>
            <h3>Coverage by ecosystem</h3>
            ${table(["Ecosystem", "Dependencies", "Versioned", "Unresolved", "Advisories"], ecosystemRows, "No supported dependency ecosystems were detected.")}
            ${limitationRows}
            ${sourceDetails}
        </section>
    `;
}



function outsystemsCoverageCard(model) {
    const coverage = model && model.coverage;
    const modules = Array.isArray(model && model.modules) ? model.modules : [];
    if (!coverage || !modules.length) return "";

    const rows = modules.map(module => {
        const collections = Object.entries(module.collection_coverage || {}).map(([name, item]) => {
            const count = Number(item.items || 0);
            const invalid = Number(item.invalid_entries || 0);
            return `<li><strong>${escapeHtml(name.replaceAll("_", " "))}</strong>: ${escapeHtml(item.status || "unknown")} · ${count} items${invalid ? ` · ${invalid} invalid` : ""}</li>`;
        }).join("");
        const counts = Object.entries(module.construct_counts || {})
            .map(([name, count]) => `${escapeHtml(name.replaceAll("_", " "))}: ${Number(count || 0)}`)
            .join(" · ");
        const limitations = (module.coverage_limitations || [])
            .map(item => escapeHtml(item)).join("; ");
        return [
            escapeHtml(module.name || "Unnamed module"),
            `<span class="pill ${module.coverage_status === "complete" ? "pill--met" : "pill--missed"}">${escapeHtml(module.coverage_status || "unknown")}</span>`,
            counts || "No construct inventory",
            `<details><summary>Collection details</summary><ul>${collections}</ul>${limitations ? `<p class="muted">${limitations}</p>` : ""}</details>`,
        ];
    });

    return `
        <section class="card" id="outsystems-coverage">
            <div class="card__head">
                <h2>OutSystems model coverage</h2>
                <span class="pill ${coverage.status === "complete" ? "pill--met" : "pill--missed"}">${escapeHtml(coverage.status || "unknown")}</span>
            </div>
            <div class="kpi-grid">
                <div><strong>${Number(coverage.modules_total || 0)}</strong><div class="muted">Modules</div></div>
                <div><strong>${Number(coverage.modules_complete || 0)}</strong><div class="muted">Complete</div></div>
                <div><strong>${Number(coverage.modules_partial || 0)}</strong><div class="muted">Partial</div></div>
            </div>
            ${table(["Module", "Coverage", "Construct inventory", "Collection evidence"], rows, "No OutSystems modules were included in this export.")}
        </section>
    `;
}
