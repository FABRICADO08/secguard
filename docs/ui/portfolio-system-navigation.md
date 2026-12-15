# Portfolio and System Summary navigation model

This is the approved Phase 5 target navigation model, first implemented as an interactive prototype in `frontend/phase5-ux-preview.html`. The prototype is sample data and is not the production application shell.

## Information architecture

### Portfolio

The Portfolio is the single workspace landing page and replaces the conceptual split between Overview and My Applications.

- Portfolio health: one weighted score for the portfolio, with a trend over time.
- Systems: ranked list of monitored applications with their current health, risk and last scan.
- Objectives: workspace-level target progress and attention status.
- Scan activity: recent scan outcomes and execution state.
- Add system: the single entry point for registering a monitored application.

The prototype's left rail contains Portfolio, Systems, Objectives and Scan activity. Systems, Objectives and Scan activity navigate to sections of the Portfolio page; they are not competing top-level dashboards.

### System Summary

Selecting a system opens one System Summary page. It has one system-level health score and one tab strip:

1. Security — vulnerabilities, secrets, configuration risks and remediation.
2. Maintainability — code health, duplication, complexity and maintenance signals.
3. Architecture — system structure, dependencies and architecture health.
4. Open source — third-party components, licences and known advisories.

Each tab is addressable by a URL hash in the prototype (`#security`, `#maintainability`, `#architecture`, `#open-source`). The selected tab is represented by `aria-selected`, and the tab list supports arrow-key, Home and End navigation. A direct link opens the System Summary with the requested tab selected.

## Interaction and responsive rules

- The primary left rail is the only global navigation; avoid a second drawer or duplicate tab strip.
- On narrow screens the rail becomes a dismissible navigation panel and the page content uses a single column.
- At 360px, system tables may scroll within their own container; the page itself should not gain horizontal overflow.
- All interactive controls must have visible keyboard focus and accessible names.
- Tabs must expose tab/tabpanel semantics and remain keyboard operable.
- Reduced-motion preferences must be respected.
- One portfolio health score and one system health score are displayed in their respective contexts; avoid competing duplicate score widgets.

## Route migration requirements for production implementation

The prototype establishes the target information architecture, not a substitute for production route migration. Before removing legacy routes, the implementation must:

- Map the existing Overview, My Applications and legacy health URLs to the Portfolio or System Summary destinations.
- Preserve query parameters and selected-system identifiers when redirecting.
- Use permanent redirects only after confirming no deep links or external integrations rely on the old route.
- Keep existing add-system, scan, findings, report and integration workflows reachable.
- Add route-level regression tests for legacy redirects and direct tab links.

## Evidence and limitations

The mock-up is a clickable, standalone sample-data prototype. It is approved for implementation direction. It does not itself complete the production consolidation of Overview/My Applications, route redirects, data-backed Portfolio cards or the live System Summary. Those are tracked separately in Phase 5 issues #211 and #212.
