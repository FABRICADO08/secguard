/* SecGuard administrator access management. */
const view = renderShell({
    scope: "portfolio",
    active: "access",
    period: false,
    breadcrumbs: [
        { text: "Administration" },
        { text: "Access management" },
    ],
});
let users = [];
let applications = [];

function roleLabel(role) {
    return role === "SEC_Administrator" ? "Administrator" : "User";
}

function renderUser(user, index) {
    const isAdmin = user.role === "SEC_Administrator";
    const teamApps = user.team_applications || [];
    const options = applications.map(app => {
        const viaTeam = teamApps.includes(app.key);
        const checked = viaTeam || (user.applications || []).includes(app.key);
        return `
            <label class="access-app-option">
                <input type="checkbox" data-app="${escapeHtml(app.key)}" data-index="${index}"
                    ${checked ? "checked" : ""} ${isAdmin || viaTeam ? "disabled" : ""}>
                <span><strong>${escapeHtml(app.name)}</strong>
                    <small>${escapeHtml(app.platform)} · ${escapeHtml(app.key)}${viaTeam ? " · Team membership" : ""}</small></span>
            </label>
        `;
    }).join("");
    return `
        <article class="access-user-card" data-user-index="${index}">
            <div class="access-user-card__identity">
                <span class="access-avatar">${escapeHtml(user.login.slice(0, 1).toUpperCase())}</span>
                <div><strong>${escapeHtml(user.login)}</strong>
                    <small>${user.protected ? "Environment-protected administrator" : "GitHub account"}</small>
                </div>
            </div>
            <div class="access-user-card__role">
                <label for="role-${index}">Security role</label>
                <select id="role-${index}" data-role-index="${index}" ${user.protected ? "disabled" : ""}>
                    <option value="SEC_User" ${!isAdmin ? "selected" : ""}>SEC_User</option>
                    <option value="SEC_Administrator" ${isAdmin ? "selected" : ""}>SEC_Administrator</option>
                </select>
            </div>
            <div class="access-user-card__apps">
                <div class="access-user-card__apps-head">
                    <div><strong>Application access</strong>
                        <small>${isAdmin ? "Administrators automatically access every application." : `${(user.applications || []).length + teamApps.length} assigned application(s)`}</small>
                    </div>
                    <button class="button button--ghost button--small" type="button" data-toggle-apps="${index}">
                        ${isAdmin ? "Global access" : "Manage access"}
                    </button>
                </div>
                <div class="access-app-picker" id="apps-${index}" ${isAdmin ? "hidden" : ""}>
                    ${options || '<p class="muted">No scanned applications are available to assign yet.</p>'}
                </div>
            </div>
            <div class="access-user-card__actions">
                ${user.protected ? '<span class="pill">Protected</span>' : `<button class="button button--danger button--ghost button--small" type="button" data-remove-user="${index}">Remove user</button>`}
            </div>
        </article>
    `;
}

function render() {
    view.innerHTML = `
        <div class="admin-page">
            <header class="admin-heading">
                <div><div class="eyebrow">SECURITY GOVERNANCE</div>
                    <h1>Access management</h1>
                    <p>Control who can see applications and manage the SecGuard platform.</p>
                </div>
                <span class="admin-heading__status"><i></i> Administrator workspace</span>
            </header>
            <section class="access-role-grid">
                <article class="access-role-card access-role-card--admin">
                    <span class="access-role-card__code">SEC_Administrator</span>
                    <h2>Full platform access</h2>
                    <p>Manage users, roles, application assignments, global settings, scans, findings and reports across the entire portfolio.</p>
                    <span class="access-role-card__scope">All applications · All administration</span>
                </article>
                <article class="access-role-card">
                    <span class="access-role-card__code">SEC_User</span>
                    <h2>Assigned application access</h2>
                    <p>Access only the applications assigned to the account. Unassigned applications remain invisible, including through direct API requests.</p>
                    <span class="access-role-card__scope">Explicit application membership</span>
                </article>
            </section>
            <section class="card access-management">
                <div class="card__head"><div><h2>Users and permissions</h2>
                    <p class="muted">Assign roles and application membership. Changes take effect on the next request.</p>
                </div><span class="pill">${users.length} users · ${applications.length} applications</span></div>
                <div class="access-add-user">
                    <div class="field"><label for="newLogin">GitHub username</label>
                        <input id="newLogin" maxlength="39" placeholder="e.g. jane-doe" autocomplete="off"></div>
                    <div class="field"><label for="newRole">Role</label>
                        <select id="newRole"><option value="SEC_User">SEC_User</option><option value="SEC_Administrator">SEC_Administrator</option></select></div>
                    <button class="button" id="addUser" type="button">Add user</button>
                </div>
                <div id="userList" class="access-user-list">${users.length ? users.map(renderUser).join("") : '<div class="empty">No managed users yet. Add a GitHub username to get started.</div>'}</div>
                <div id="accessNotice" aria-live="polite"></div>
                <div class="access-footer">
                    <span class="muted">SEC_User access is denied by default until an application is assigned.</span>
                    <button class="button" id="saveAccess" type="button">Save access changes</button>
                </div>
            </section>
        </div>
    `;
    bind();
}

function bind() {
    document.getElementById("addUser").addEventListener("click", () => {
        const login = document.getElementById("newLogin").value.trim();
        const role = document.getElementById("newRole").value;
        if (!/^[A-Za-z0-9-]{1,39}$/.test(login)) {
            notice("Enter a valid GitHub username (letters, numbers and hyphens).", true);
            return;
        }
        if (users.some(user => user.login.toLowerCase() === login.toLowerCase())) {
            notice("That user is already in the access list.", true);
            return;
        }
        users.push({ login, role, applications: [], protected: false });
        render();
    });
    document.querySelectorAll("[data-role-index]").forEach(select => {
        select.addEventListener("change", () => {
            const user = users[Number(select.dataset.roleIndex)];
            user.role = select.value;
            if (user.role === "SEC_Administrator") user.applications = [];
            render();
        });
    });
    document.querySelectorAll("[data-app]").forEach(input => {
        input.addEventListener("change", () => {
            const user = users[Number(input.dataset.index)];
            const key = input.dataset.app;
            user.applications = input.checked
                ? [...new Set([...user.applications, key])]
                : user.applications.filter(item => item !== key);
            const hint = document.querySelector(`[data-user-index="${input.dataset.index}"] .access-user-card__apps-head small`);
            if (hint) hint.textContent = `${user.applications.length + (user.team_applications || []).length} assigned application(s)`;
        });
    });
    document.querySelectorAll("[data-toggle-apps]").forEach(button => {
        button.addEventListener("click", () => {
            const picker = document.getElementById(`apps-${button.dataset.toggleApps}`);
            picker.hidden = !picker.hidden;
            button.textContent = picker.hidden ? "Manage access" : "Hide applications";
        });
    });
    document.querySelectorAll("[data-remove-user]").forEach(button => {
        button.addEventListener("click", () => {
            users.splice(Number(button.dataset.removeUser), 1);
            render();
        });
    });
    document.getElementById("saveAccess").addEventListener("click", save);
}

function notice(message, error = false) {
    document.getElementById("accessNotice").innerHTML =
        `<div class="notice ${error ? "notice--error" : "notice--success"}">${escapeHtml(message)}</div>`;
}

async function save() {
    const button = document.getElementById("saveAccess");
    button.disabled = true;
    button.textContent = "Saving…";
    try {
        const response = await apiFetch("/api/admin/access-control", {
            method: "PUT",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ users: users.map(({ login, role, applications }) => ({ login, role, applications })) }),
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Could not save access settings.");
        users = data.users;
        render();
        notice("Access settings saved successfully.");
    } catch (error) {
        notice(error.message, true);
    } finally {
        const current = document.getElementById("saveAccess");
        if (current) {
            current.disabled = false;
            current.textContent = "Save access changes";
        }
    }
}

async function load() {
    try {
        const response = await apiFetch("/api/admin/access-control");
        const data = await response.json();
        if (response.status === 403) {
            view.innerHTML = `<section class="card empty"><h1>Administrator access required</h1><p>${escapeHtml(data.error || "Your account cannot manage access.")}</p><a class="button" href="/applications.html">Return to applications</a></section>`;
            return;
        }
        if (!response.ok) throw new Error(data.error || "Could not load access settings.");
        users = data.users || [];
        applications = data.applications || [];
        render();
    } catch (error) {
        view.innerHTML = `<section class="card"><div class="notice notice--error">${escapeHtml(error.message)}</div></section>`;
    }
}
load();
