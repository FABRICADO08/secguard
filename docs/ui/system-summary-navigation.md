# System navigation and accessibility

**Updated 2026-12-15 after review against Sigrid.** The left rail is context-aware. Portfolio pages list Portfolio Overview, the portfolio quality aspects (Open Source Health, Security) and All Systems. Once a system is open, the rail lists that system's own pages: System Overview and the quality aspects Maintainability, Architecture, Open Source Health and Security, each on its own page, with Back to Portfolio at the top. There is no horizontal system tab strip. The table below keeps the routes; read "tab" as "rail entry".

## Domains and routes

| Domain | Route | Purpose |
|---|---|---|
| Summary | `/application.html?application=<id>` | System identity, latest scan, rating, objectives and history |
| Security | `/system-security.html?application=<id>` | Security posture and findings |
| Maintainability | `/application-health.html?application=<id>` | Code quality, maintainability and supporting health indicators |
| Architecture | `/attack-surface.html?application=<id>` | Discovered assets and system structure |
| Open source | `/portfolio-open-source.html?application=<id>` | Dependency, advisory and licence information filtered to the selected system |

The selected system identifier is carried in every link. The Open source page uses it to filter its system list, library usage and supply-chain signals. The system tabs are direct links and can be bookmarked or opened in a new tab.

The Findings route remains available from Security finding links and is treated as part of the Security domain rather than another top-level tab.

## Navigation behaviour

- The rail shows the portfolio links on portfolio pages and the system links on system pages.
- The current page uses `aria-current="page"`; the entries are plain links with native keyboard behaviour.
- Maintainability opens the health page for repository systems; other platforms are sent to Security because they have no repository health data.
- The global navigation drawer retains its existing focus trap and Escape behaviour.

## Accessibility checks

The automated browser regression exercises direct system-domain links, selected-tab semantics, keyboard focus movement, the global Portfolio active state and a 360px viewport.

The shared shell palette used by the tabs has the following calculated WCAG contrast ratios against white:

| Foreground | Hex | Contrast | WCAG AA normal text |
|---|---|---:|---|
| Selected tab text | `#0f4ba8` | 8.10:1 | Pass |
| Focus outline | `#1665d8` | 5.40:1 | Pass |
| Inactive tab text | `#5b6878` | 5.68:1 | Pass |
| Main text | `#16202e` | 16.40:1 | Pass |

The tab underline is an additional selected-state cue; colour is not the only indicator. Re-run the browser suite and review the contrast table whenever the shell palette changes.
