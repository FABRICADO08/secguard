# UI accessibility and responsive review

## Implemented shared-shell baseline
- Pages rendered through `renderShell()` include a keyboard-visible skip link to a programmatically focusable main content landmark.
- Shared controls use a consistent high-visibility keyboard focus indicator.
- Focus indicators retain a system-colour fallback in Windows forced-colours mode.
- Reduced-motion preferences are respected for transitions and animations.
- Existing responsive drawer behaviour, Escape handling, focus return and focus containment remain in place.

## Automated keyboard regression coverage

Playwright browser smoke tests assert that the skip link is the first keyboard stop, activates and focuses the main landmark, and that mobile navigation opens, moves focus into the drawer, closes on Escape and returns focus to its trigger. These checks run alongside the route smoke matrix at 360, 768, 1024 and 1440 CSS-pixel widths.

## Automated large-table coverage
- Findings and Manage systems render at most 25 rows by default, provide accessible 25/50/100 row-size controls and first/previous/next/last navigation, and announce the visible range.
- Findings filter changes and Manage systems search changes reset to page one; the Findings CSV export includes every filtered record, not just the current page.
- The primary route smoke matrix checks 360, 768, 1024 and 1440 CSS-pixel widths; the large Findings table also checks 390px and keyboard pagination.
- Shared loading states use a polite status announcement; failed loads use alert semantics; success, warning and informational notices are announced politely.
- The shared shell names scrollable table regions, gives tables accessible names when they lack captions/labels, and assigns column scope to table headers.
- A primary-route browser audit checks accessible names on all visible inputs, selects and textareas, and on every chart SVG exposed as an image. Production routes use no custom HTML dialog; destructive confirmations use the browser's native confirmation dialog.


## Automated shared-shell contrast baseline

The shared-shell palette is checked directly from `frontend/css/shell.css` by `tests/test_accessibility_contrast.py`. Ratios below use WCAG relative luminance; normal text must reach 4.5:1 and focus/non-text indicators must reach 3:1.

| Foreground / state | Background | Measured ratio | Threshold |
| --- | --- | ---: | ---: |
| Body text `#192f3c` | Page surface `#f4f7fb` | 12.92:1 | 4.5:1 |
| Muted text `#526b79` | White surface `#ffffff` | 5.62:1 | 4.5:1 |
| Muted text `#526b79` | Page surface `#f4f7fb` | 5.23:1 | 4.5:1 |
| Faint text `#607987` | White surface `#ffffff` | 4.58:1 | 4.5:1 |
| Navigation group `#9fb3c8` | Navigation `#102a43` | 6.80:1 | 4.5:1 |
| Navigation link `#d5e0ea` | Navigation `#102a43` | 10.93:1 | 4.5:1 |
| Hover link `#ffffff` | Hover `#1b3a56` | 11.76:1 | 4.5:1 |
| Active link `#ffffff` | Active `#214461` | 10.17:1 | 4.5:1 |
| Focus ring `#38b4c4` | Navigation `#102a43` | 5.92:1 | 3:1 |
| Focus ring `#38b4c4` | Active navigation `#214461` | 4.11:1 | 3:1 |
| Skip-link text `#07596a` | Skip-link white surface `#ffffff` | 7.94:1 | 4.5:1 |
| Global focus accent `#087b91` | Page surface `#f4f7fb` | 4.60:1 | 3:1 |

This is a regression guard for the listed shared-shell color pairs only. It does not establish contrast for every chart series, severity badge, third-party widget, browser-rendered state or customer-provided content. The route-level screen-reader and assistive-technology review remains outstanding; this automated result does not replace that human verification.

## Required verification before closing Phase 5 UI acceptance criteria
The code changes and automated checks are a baseline, not a claim of WCAG conformance. The route-level manual matrix below remains outstanding. Complete and record these checks on Portfolio, Manage systems, system Summary, Security, Findings, New scan and Settings:
1. Keyboard-only pass for skip link, navigation, global search, forms, tables, dialogs, pagination and destructive actions.
2. Screen-reader pass for landmarks, page titles, headings, form labels/errors, table headers, status announcements and chart alternatives.
3. Contrast pass: normal text 4.5:1, large text 3:1, focus indicators and non-text controls 3:1 where applicable.
4. Responsive pass at 360, 390, 768, 1024 and 1440 CSS pixels; verify no clipped actions or inaccessible overflow.
5. State pass for loading, empty, error, success, permission-denied and retry states.
6. Regression pass for add-system, manual scan, scheduled scan status, finding triage, report/export and sign-out.

Record browser/assistive-technology versions, route, viewport, outcome and evidence for each check. Do not mark Phase 5 UI acceptance criteria complete until the route matrix is reviewed and critical regressions are fixed.
