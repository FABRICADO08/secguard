# System Summary navigation and accessibility

The System Summary is the single system-level navigation context. The global left rail contains Portfolio and Workspace destinations; system domains are presented in one horizontal tab strip beneath the top bar.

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

- The global left rail is shared across the product; system pages highlight Portfolio as the current workspace.
- Exactly one System Summary tab strip is rendered for a system context.
- The selected domain uses `aria-current="page"`; the tab-like links retain native link and keyboard semantics.
- The tab list supports ArrowLeft/ArrowRight and Home/End focus movement. Enter activates the focused link (manual activation).
- On narrow screens the tab strip scrolls horizontally within its own container; the document itself does not gain horizontal overflow.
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
