/* Health score explanations, strengths and per-scan history components. */

function healthHistoryCard(history) {
    if (!Array.isArray(history) || !history.length) {
        return "";
    }
    const score = (entry, key) => {
        const value = ((entry.health || {})[key] || {}).score;
        return value === null || value === undefined ? null : Number(value);
    };
    const rows = history.map((entry, index) => {
        const current = score(entry, "overall");
        const previous = index ? score(history[index - 1], "overall") : null;
        const delta = current === null || previous === null ? null : current - previous;
        return { entry, delta };
    }).reverse();
    return `
        <section class="card" id="health-history">
            <div class="card__head">
                <h2>Health score history</h2>
                <span class="muted">${history.length} stored scan(s)</span>
            </div>
            ${table(
                ["Scan date", "Overall", "Change", "Security", "Open source", "Maintainability", "Coverage"],
                rows.map(({ entry, delta }) => `
                    <tr>
                        <td data-label="Scan date">${escapeHtml(formatDateTime(entry.scan_date))}</td>
                        <td data-label="Overall">${score(entry, "overall") ?? "—"}</td>
                        <td data-label="Change">${delta === null ? "—" : `${delta > 0 ? "+" : ""}${delta}`}</td>
                        <td data-label="Security">${score(entry, "security") ?? "—"}</td>
                        <td data-label="Open source">${score(entry, "open_source") ?? "—"}</td>
                        <td data-label="Maintainability">${score(entry, "maintainability") ?? "—"}</td>
                        <td data-label="Coverage">${escapeHtml((entry.health || {}).overall?.status || "unknown")}</td>
                    </tr>
                `)
            )}
        </section>
    `;
}


function healthExplanationCard(health) {
    const aspects = [
        ["overall", "Overall health"],
        ["security", "Security"],
        ["open_source", "Open source"],
        ["maintainability", "Maintainability"],
    ];
    const sections = aspects.map(([key, label]) => {
        const aspect = health[key] || {};
        const explanation = aspect.explanation || {};
        const drivers = Array.isArray(explanation.drivers) ? explanation.drivers : [];
        const strengths = Array.isArray(explanation.strengths) ? explanation.strengths : [];
        const limitations = Array.isArray(explanation.limitations) ? explanation.limitations : [];
        const strengthRows = strengths.map(strength => `
            <li>
                <strong>${escapeHtml(strength.label || "Positive signal")}</strong>
                ${strength.detail ? `<div class="row-meta">${escapeHtml(strength.detail)}</div>` : ""}
                ${strength.system ? `<div class="row-meta">${escapeHtml(strength.system)}</div>` : ""}
                ${strength.dimension ? `<div class="row-meta">${escapeHtml(strength.dimension)}</div>` : ""}
            </li>
        `).join("");
        const driverRows = drivers.length
            ? drivers.map(driver => `
                <li>
                    <strong>${escapeHtml(driver.label || driver.rule_id || "Score driver")}</strong>
                    <span class="muted">${Number(driver.impact || 0).toFixed(1)} points</span>
                    ${driver.location ? `<div class="row-meta">${escapeHtml(driver.location)}</div>` : ""}
                </li>
            `).join("")
            : '<li class="muted">No negative score drivers were recorded.</li>';
        const limitationRows = limitations.map(item =>
            `<li class="muted">${escapeHtml(item)}</li>`
        ).join("");
        return `
            <div class="grid-two">
                <div>
                    <h3>${escapeHtml(label)} · ${escapeHtml(titleCase(aspect.status || "unknown"))}</h3>
                    <p class="muted">${escapeHtml(explanation.formula || "Scoring formula unavailable for this historical report.")}</p>
                    <ul class="metric-list">${driverRows}</ul>
                    <h3>Positive signals</h3>
                    ${strengthRows
                        ? `<ul class="metric-list">${strengthRows}</ul>`
                        : '<p class="muted">No positive signals recorded for this dimension.</p>'}
                </div>
                <div>
                    <h3>Coverage and limitations</h3>
                    ${limitationRows
                        ? `<ul class="metric-list">${limitationRows}</ul>`
                        : '<p class="muted">No scoring limitations recorded.</p>'}
                </div>
            </div>
        `;
    }).join("");
    return `
        <section class="card" id="health-explanations">
            <div class="card__head">
                <h2>Why these scores?</h2>
                <span class="muted">Scoring version ${escapeHtml(health.scoring_version || "legacy")}</span>
            </div>
            ${sections}
        </section>
    `;
}


