/*
|--------------------------------------------------------------------------
| Application shell
|--------------------------------------------------------------------------
| Every page calls renderShell() with its scope and breadcrumbs; the single
| left navigation and the top bar are produced here so navigation stays
| identical across the product and on every screen size.
*/

const PERIOD_KEY = "secguardPeriod";

const PERIODS = [
    { value: "3", label: "Last 3 months" },
    { value: "6", label: "Last 6 months" },
    { value: "12", label: "Last 12 months" },
];

const ICONS = {
    overview:
        '<path d="M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-5H4zM14 8h6V4h-6z"/>',
    security:
        '<path d="M12 2 4 5.5v6c0 4.6 3.4 8.4 8 9.5 4.6-1.1 8-4.9 8-9.5v-6z"/>',
    surface:
        '<path d="M12 2 2 8l10 6 10-6zM2 16l10 6 10-6-2.5-1.5L12 19 4.5 14.5z"/>',
    scan:
        '<path d="M11 3a8 8 0 1 0 4.9 14.3l4.4 4.4 1.4-1.4-4.4-4.4A8 8 0 0 0 11 3m0 2a6 6 0 1 1 0 12 6 6 0 0 1 0-12"/>',
    repository:
        '<path d="M5 3h11l3 3v15H5zm3 5v2h8V8zm0 4v2h8v-2zm0 4v2h5v-2z"/>',
    settings:
        '<path d="M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8m9 4-2-.6a7 7 0 0 0-.7-1.7l1-1.8-1.6-1.6-1.8 1a7 7 0 0 0-1.7-.7L13.6 3h-3.2L9.8 5a7 7 0 0 0-1.7.7l-1.8-1L4.7 6.3l1 1.8a7 7 0 0 0-.7 1.7L3 10.4v3.2l2 .6c.2.6.4 1.2.7 1.7l-1 1.8 1.6 1.6 1.8-1c.5.3 1.1.5 1.7.7l.6 2h3.2l.6-2c.6-.2 1.2-.4 1.7-.7l1.8 1 1.6-1.6-1-1.8c.3-.5.5-1.1.7-1.7l2-.6z"/>',
};


function icon(name) {
    return `
        <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
            ${ICONS[name] || ""}
        </svg>
    `;
}


function currentPeriod() {
    const stored = storedValue(PERIOD_KEY);

    return PERIODS.some(period => period.value === stored)
        ? stored
        : "12";
}


function periodMonths() {
    return Number(currentPeriod());
}


function periodLabel() {
    const months = periodMonths();

    const end = new Date();

    const start = new Date(
        end.getFullYear(),
        end.getMonth() - (months - 1),
        1
    );

    const format = date =>
        date.toLocaleDateString("en-US", {
            month: "short",
            year: "numeric",
        });

    return `${format(start)} - ${format(end)}`;
}

function bindSearchableRows({ rows, search, select, render, emptyRow, afterRender }) {
    const paint = () => {
        const term = search.value.trim();
        const matching = select(term);
        rows.innerHTML = matching.length
            ? matching.map(render).join("")
            : emptyRow;
        if (afterRender) afterRender(matching, term);
    };
    search.addEventListener("input", paint);
    paint();
    return paint;
}


function navigationFor(applicationId) {
    const suffix = applicationId
        ? `?application=${encodeURIComponent(applicationId)}`
        : "";

    const groups = [
        {
            label: "Portfolio",
            links: [
                { scope: "portfolio", id: "overview", icon: "overview", text: "Portfolio", href: "/dashboard.html" },
                { scope: "portfolio", id: "applications", icon: "repository", text: "Manage systems", href: "/manage-systems.html" },
                { scope: "portfolio", id: "security", icon: "security", text: "Security", href: "/portfolio-security.html" },
                { scope: "portfolio", id: "opensource", icon: "repository", text: "Open source", href: "/portfolio-open-source.html" },
            ],
        },
    ];

    groups.push({
        label: "Workspace",
        links: [
            { scope: "workspace", id: "scan", icon: "scan", text: "New scan", href: "/index.html" },
            { scope: "workspace", id: "settings", icon: "settings", text: "Settings", href: "/settings.html" },
        ],
    });

    return groups;
}


function systemTabsMarkup(applicationId, active, scope) {
    const openSourceSystem = scope === "portfolio"
        && active === "opensource"
        && new URLSearchParams(window.location.search).has("application");
    if (!applicationId || (scope !== "system" && !openSourceSystem)) {
        return "";
    }

    const selected = {
        overview: "summary",
        health: "maintainability",
        security: "security",
        surface: "architecture",
        findings: "security",
        opensource: "opensource",
    }[active] || "summary";
    const suffix = `?application=${encodeURIComponent(applicationId)}`;
    const tabs = [
        { id: "summary", label: "Summary", href: `/application.html${suffix}` },
        { id: "security", label: "Security", href: `/system-security.html${suffix}` },
        { id: "maintainability", label: "Maintainability", href: `/application-health.html${suffix}` },
        { id: "architecture", label: "Architecture", href: `/attack-surface.html${suffix}` },
        { id: "opensource", label: "Open source", href: `/portfolio-open-source.html${suffix}` },
    ];

    return `
        <nav class="system-tabs" aria-label="System Summary navigation">
            <span class="system-tabs__label">System Summary</span>
            <div class="system-tabs__list" role="group" aria-label="System Summary domains">
                ${tabs.map(tab => {
                    const current = tab.id === selected;
                    return `
                        <a
                            class="system-tab${current ? " is-active" : ""}"
                            href="${escapeHtml(tab.href)}"
                            ${current ? 'aria-current="page"' : ""}
                        >${escapeHtml(tab.label)}</a>
                    `;
                }).join("")}
            </div>
        </nav>
    `;
}


function wireSystemTabs() {
    const tablist = document.querySelector('[role="group"][aria-label="System Summary domains"]');
    if (!tablist) return;
    const tabs = [...tablist.querySelectorAll(".system-tab")];

    tablist.addEventListener("keydown", event => {
        const current = tabs.indexOf(document.activeElement);
        if (current < 0) return;
        let next = current;
        if (event.key === "ArrowRight") next = (current + 1) % tabs.length;
        else if (event.key === "ArrowLeft") next = (current + tabs.length - 1) % tabs.length;
        else if (event.key === "Home") next = 0;
        else if (event.key === "End") next = tabs.length - 1;
        else return;
        event.preventDefault();
        tabs[next].focus();
    });
}


function breadcrumbMarkup(trail) {
    return trail
        .map((crumb, position) => {
            const last = position === trail.length - 1;

            const label = escapeHtml(crumb.text);

            const node = crumb.href && !last
                ? `<a href="${escapeHtml(crumb.href)}">${label}</a>`
                : `<span${last ? ' aria-current="page"' : ""}>${label}</span>`;

            return position === 0
                ? node
                : `<span class="sep">&rsaquo;</span>${node}`;
        })
        .join("");
}


async function fillUserSlot() {
    const me = await currentUser();
    const slot = document.getElementById("userSlot");

    if (slot) {
        slot.innerHTML = userChipMarkup(me);
        bindSignOut();
    }

}


/*
 * A table that scrolls sideways has to be reachable by keyboard. Pages fill
 * the view after it renders, so watch for tables as they appear.
 */
function keepScrollRegionsReachable(view) {
    if (!view || typeof MutationObserver === "undefined") return;

    const mark = () => {
        view.querySelectorAll(".table-wrap").forEach(region => {
            const table = region.querySelector("table");
            const heading = region.closest(".card")?.querySelector("h2")
                || view.querySelector("h1");
            const label = table?.getAttribute("aria-label")
                || heading?.textContent?.trim().replace(/\s+/g, " ")
                || "Data";

            if (!region.hasAttribute("tabindex")) region.tabIndex = 0;
            if (!region.hasAttribute("role")) region.setAttribute("role", "region");
            if (!region.hasAttribute("aria-label")) {
                region.setAttribute("aria-label", `${label}; scrolls horizontally when needed`);
            }
        });

        view.querySelectorAll(".table-wrap table, table.data").forEach(table => {
            const heading = table.closest(".card")?.querySelector("h2")
                || view.querySelector("h1");
            const label = heading?.textContent?.trim().replace(/\s+/g, " ") || "Data";
            if (
                !table.hasAttribute("aria-label")
                && !table.hasAttribute("aria-labelledby")
                && !table.querySelector("caption")
            ) {
                table.setAttribute("aria-label", `${label} table`);
            }
            table.querySelectorAll("thead th:not([scope])").forEach(cell => {
                cell.setAttribute("scope", "col");
            });
        });

        view.querySelectorAll(".notice").forEach(notice => {
            const isError = notice.classList.contains("notice--error");
            if (!notice.hasAttribute("role")) {
                notice.setAttribute("role", isError ? "alert" : "status");
            }
            if (!notice.hasAttribute("aria-live")) {
                notice.setAttribute("aria-live", isError ? "assertive" : "polite");
            }
        });

        view.querySelectorAll(".empty").forEach(empty => {
            if (empty.closest("td, th")) return;
            if (!empty.hasAttribute("role")) empty.setAttribute("role", "status");
            if (!empty.hasAttribute("aria-live")) empty.setAttribute("aria-live", "polite");
        });
    };

    new MutationObserver(mark).observe(view, { childList: true, subtree: true });
    mark();
}


/**
 * Render the shell and return the element pages should fill.
 *
 * options: { scope, active, applicationId, breadcrumbs, period, tools }
 */
function renderShell(options) {
    const settings = options || {};

    const scope = settings.scope || "portfolio";

    const applicationId =
        settings.applicationId || currentApplicationId();

    const groupsData = navigationFor(applicationId);

    const activeKey = `${scope}:${settings.active}`;
    const systemOpenSource = scope === "portfolio"
        && settings.active === "opensource"
        && new URLSearchParams(window.location.search).has("application");
    const isSystemContext = scope === "system" || systemOpenSource;

    // Scan and Settings are workspace pages whatever scope they pass.
    const isActive = link =>
        (!systemOpenSource && `${link.scope}:${link.id}` === activeKey) ||
        (isSystemContext && link.scope === "portfolio" && link.id === "overview") ||
        (link.scope === "workspace" && link.id === settings.active);

    const groups = groupsData
        .map(group => `
            ${group.label
                ? `<div class="nav__group">${escapeHtml(group.label)}</div>`
                : ""}

            ${group.links
                .map(link => `
                    <a
                        class="nav__link ${
                            isActive(link) ? "is-active" : ""
                        }"
                        href="${escapeHtml(link.href)}"
                        ${isActive(link) ? 'aria-current="page"' : ""}
                    >
                        ${icon(link.icon)}
                        <span>${escapeHtml(link.text)}</span>
                    </a>
                `)
                .join("")}
        `)
        .join("");

    const periodChip = settings.period === false
        ? ""
        : `
            <label class="chip" for="periodSelect">
                <span id="periodLabel">${escapeHtml(periodLabel())}</span>
                <select
                    id="periodSelect"
                    aria-label="Reporting period"
                    style="border:0;background:none;padding:0;width:auto"
                >
                    ${PERIODS.map(period => `
                        <option
                            value="${period.value}"
                            ${period.value === currentPeriod()
                                ? "selected"
                                : ""}
                        >
                            ${period.label}
                        </option>
                    `).join("")}
                </select>
            </label>
        `;

    document.body.innerHTML = `
        <a class="skip-link" href="#view">Skip to main content</a>

        <div class="app">

            <aside class="nav" id="navDrawer" aria-label="Main navigation">

                <div class="nav__head">

                    <a class="nav__brand" href="/dashboard.html">
                        <img src="/img/secguard-shield.png" alt="">
                        <span>SecGuard</span>
                    </a>

                    <button
                        class="nav__close"
                        id="navClose"
                        type="button"
                        aria-label="Close navigation"
                    >
                        &times;
                    </button>

                </div>

                ${groups}

            </aside>

            <div class="scrim" id="navScrim"></div>

            <div class="main">

                <header class="topbar">

                    <button
                        class="topbar__menu"
                        id="navToggle"
                        type="button"
                        aria-label="Open navigation"
                        aria-expanded="false"
                    >
                        Menu
                    </button>

                    <div class="breadcrumbs">
                        ${breadcrumbMarkup(settings.breadcrumbs || [])}
                    </div>

                    <div class="search" role="search">
                        <label class="sr-only" for="globalSearch">Search systems</label>
                        <input
                            id="globalSearch"
                            type="search"
                            role="combobox"
                            autocomplete="off"
                            placeholder="Search systems (press /)"
                            aria-expanded="false"
                            aria-controls="searchResults"
                        >
                        <ul id="searchResults" class="search__results" role="listbox" hidden></ul>
                    </div>

                    <div class="topbar__tools">
                        ${periodChip}
                        ${settings.tools || ""}
                        <span id="userSlot"></span>
                    </div>

                </header>

                ${systemTabsMarkup(applicationId, settings.active, scope)}

                <main class="content" id="view" tabindex="-1"></main>

            </div>

        </div>
    `;

    wireNavDrawer();
    wireSearch();
    keepScrollRegionsReachable(document.getElementById("view"));
    wireSystemTabs();

    const period = document.getElementById("periodSelect");

    if (period) {
        period.addEventListener("change", () => {
            storeValue(PERIOD_KEY, period.value);

            document.getElementById("periodLabel").textContent =
                periodLabel();

            window.dispatchEvent(new CustomEvent("periodchange"));
        });
    }

    fillUserSlot();

    return document.getElementById("view");
}


/* ------------------------------------------------------- navigation drawer */

/* Same breakpoint as shell.css: below it the drawer overlays the page. */
const NARROW_SCREEN = "(max-width: 1024px)";

const FOCUSABLE = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled])";


function drawerIsOpen() {
    return document.body.classList.contains("nav-open");
}


/* A closed overlay is only slid off-screen; `inert` keeps its links out of the tab order. */
function syncDrawerAvailability() {
    const drawer = document.getElementById("navDrawer");

    if (drawer) {
        drawer.inert = window.matchMedia(NARROW_SCREEN).matches && !drawerIsOpen();
    }
}


function setDrawerOpen(open) {
    const toggle = document.getElementById("navToggle");
    const drawer = document.getElementById("navDrawer");
    const focusWasInside = drawer.contains(document.activeElement);

    document.body.classList.toggle("nav-open", open);
    toggle.setAttribute("aria-expanded", String(open));
    syncDrawerAvailability();

    if (open) {
        drawer.querySelector(FOCUSABLE)?.focus();
    } else if (focusWasInside) {
        toggle.focus();
    }
}


/* Escape closes the drawer; Tab stays inside it while it overlays the page. */
function handleDrawerKeys(event) {
    if (!drawerIsOpen() || !window.matchMedia(NARROW_SCREEN).matches) {
        return;
    }

    if (event.key === "Escape") {
        setDrawerOpen(false);
        return;
    }

    if (event.key !== "Tab") {
        return;
    }

    const items = [...document.getElementById("navDrawer").querySelectorAll(FOCUSABLE)];
    const edge = event.shiftKey ? items[0] : items[items.length - 1];

    if (items.length && document.activeElement === edge) {
        event.preventDefault();
        (event.shiftKey ? items[items.length - 1] : items[0]).focus();
    }
}


function wireNavDrawer() {
    const toggle = document.getElementById("navToggle");

    toggle.setAttribute("aria-controls", "navDrawer");
    toggle.addEventListener("click", () => setDrawerOpen(!drawerIsOpen()));
    document.getElementById("navClose").addEventListener("click", () => setDrawerOpen(false));
    document.getElementById("navScrim").addEventListener("click", () => setDrawerOpen(false));

    // The same function reference, so repeated renders never stack listeners.
    document.addEventListener("keydown", handleDrawerKeys);
    window.matchMedia(NARROW_SCREEN).addEventListener("change", syncDrawerAvailability);
    syncDrawerAvailability();
}


function renderFindingPage(applicationId, trailingBreadcrumbs) {
    return renderShell({
        scope: "system",
        active: "findings",
        applicationId,
        period: false,
        breadcrumbs: [
            { text: "Portfolio", href: "/dashboard.html" },
            {
                text: "Security",
                href: `/system-security.html?application=${
                    encodeURIComponent(applicationId)
                }`,
            },
            ...trailingBreadcrumbs,
        ],
    });
}


/*
|--------------------------------------------------------------------------
| Quick search
|--------------------------------------------------------------------------
| Finds a system by name or address. The systems are loaded the first time
| the box is used; "/" focuses it from anywhere on the page.
*/

const SEARCH_LIMIT = 8;

let searchSystems = null;
let searchActive = -1;


async function loadSearchSystems() {
    if (searchSystems) {
        return searchSystems;
    }

    const summary = await getJson("/api/portfolio/summary");

    searchSystems = summary.systems || [];

    return searchSystems;
}


function searchMatches(term) {
    const needle = term.trim().toLowerCase();

    return needle
        ? (searchSystems || [])
            .filter(system =>
                String(system.name).toLowerCase().includes(needle) ||
                String(system.url || "").toLowerCase().includes(needle))
            .slice(0, SEARCH_LIMIT)
        : [];
}


function searchOption(system, index) {
    return `
        <li role="option" id="searchOption${index}" aria-selected="${index === searchActive}">
            <a href="/application.html?application=${encodeURIComponent(system.id)}">
                <span class="row-title">${escapeHtml(system.name)}</span>
                <span class="row-meta">${escapeHtml(system.platform_label || platformLabel(system.platform))}</span>
            </a>
        </li>
    `;
}


function paintSearch(input, list, message) {
    const matches = searchMatches(input.value);
    const hasText = Boolean(input.value.trim());

    searchActive = matches.length ? Math.min(Math.max(searchActive, 0), matches.length - 1) : -1;

    list.innerHTML = message
        ? `<li class="search__empty">${escapeHtml(message)}</li>`
        : matches.length
            ? matches.map(searchOption).join("")
            : hasText ? '<li class="search__empty">No system matches.</li>' : "";

    list.hidden = !list.innerHTML;
    input.setAttribute("aria-expanded", String(!list.hidden));
}


function moveSearch(event, input, list) {
    const count = list.querySelectorAll("[role=option]").length;

    if (event.key === "Escape") {
        input.value = "";
        paintSearch(input, list);

        return;
    }

    if (!count || !["ArrowDown", "ArrowUp", "Enter"].includes(event.key)) {
        return;
    }

    event.preventDefault();

    if (event.key === "Enter") {
        list.querySelectorAll("[role=option] a")[Math.max(searchActive, 0)].click();

        return;
    }

    searchActive = (searchActive + (event.key === "ArrowDown" ? 1 : count - 1)) % count;
    paintSearch(input, list);
    input.setAttribute("aria-activedescendant", `searchOption${searchActive}`);
}


function wireSearch() {
    const input = document.getElementById("globalSearch");
    const list = document.getElementById("searchResults");

    input.addEventListener("input", async () => {
        try {
            await loadSearchSystems();
            paintSearch(input, list);
        } catch (error) {
            paintSearch(input, list, "Search is unavailable. Sign in and try again.");
        }
    });

    input.addEventListener("keydown", event => moveSearch(event, input, list));

    document.addEventListener("click", event => {
        if (!event.target.closest(".search")) {
            list.hidden = true;
            input.setAttribute("aria-expanded", "false");
        }
    });

    document.addEventListener("keydown", event => {
        const typing = event.target.closest("input, textarea, select, [contenteditable]");

        if (event.key === "/" && !typing && !event.metaKey && !event.ctrlKey) {
            event.preventDefault();
            input.focus();
        }
    });
}
