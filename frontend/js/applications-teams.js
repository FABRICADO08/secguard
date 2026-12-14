/*
|--------------------------------------------------------------------------
| Application team and business-unit helpers
|--------------------------------------------------------------------------
| Team filters and portfolio rollups are separated from the main application
| view so each browser module remains focused and maintainable.
*/

function teamOptions() {
    const units = [...new Set(teamsData.teams.map(team => team.business_unit).filter(Boolean))].sort();

    return `
        <option value="">All teams</option>
        ${teamsData.teams.map(team => `
            <option value="team:${escapeHtml(team.id)}">${escapeHtml(team.name)}</option>
        `).join("")}
        ${units.map(unit => `
            <option value="unit:${escapeHtml(unit)}">Business unit: ${escapeHtml(unit)}</option>
        `).join("")}
    `;
}


function inGroup(repository, group) {
    if (!group) {
        return true;
    }

    const [kind, value] = [group.slice(0, group.indexOf(":")), group.slice(group.indexOf(":") + 1)];

    return (repository.teams || []).some(
        team => kind === "team" ? team.id === value : team.business_unit === value
    );
}


function teamRollup(team, repositories) {
    const members = repositories.filter(item => inGroup(item, `team:${team.id}`));
    const scanned = members.filter(item => item.latest_scan);
    const measured = scanned.filter(item => item.latest_scan.objectives && item.latest_scan.objectives.met !== null);
    const meeting = measured.filter(item => item.latest_scan.objectives.met);
    const total = severity => scanned.reduce(
        (sum, item) => sum + Number((item.latest_scan.severity_counts || {})[severity] || 0), 0
    );

    return `
        <tr>
            <td data-label="Team">
                <span class="row-title">${escapeHtml(team.name)}</span>
                <div class="row-meta">${escapeHtml(team.business_unit || "No business unit")}</div>
            </td>
            <td data-label="Applications">${scanned.length} of ${members.length} scanned</td>
            <td data-label="Meeting objectives">${meeting.length} of ${measured.length}</td>
            <td data-label="Critical">${total("critical")}</td>
            <td data-label="High">${total("high")}</td>
        </tr>
    `;
}


function teamsCard(repositories) {
    if (!teamsData.teams.length) {
        return "";
    }

    return `
        <section class="card">
            <div class="card__head"><h2>Teams and business units</h2></div>
            <div class="table-wrap">
                <table class="data">
                    <thead>
                        <tr><th>Team</th><th>Applications</th><th>Meeting objectives</th><th>Critical</th><th>High</th></tr>
                    </thead>
                    <tbody>${teamsData.teams.map(team => teamRollup(team, repositories)).join("")}</tbody>
                </table>
            </div>
        </section>
    `;
}


