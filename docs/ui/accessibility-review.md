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

## Required verification before closing Phase 5 UI acceptance criteria
The code changes and automated checks are a baseline, not a claim of WCAG conformance. The route-level manual matrix below remains outstanding. Complete and record these checks on Portfolio, Manage systems, system Summary, Security, Findings, New scan and Settings:
1. Keyboard-only pass for skip link, navigation, global search, forms, tables, dialogs, pagination and destructive actions.
2. Screen-reader pass for landmarks, page titles, headings, form labels/errors, table headers, status announcements and chart alternatives.
3. Contrast pass: normal text 4.5:1, large text 3:1, focus indicators and non-text controls 3:1 where applicable.
4. Responsive pass at 360, 390, 768, 1024 and 1440 CSS pixels; verify no clipped actions or inaccessible overflow.
5. State pass for loading, empty, error, success, permission-denied and retry states.
6. Regression pass for add-system, manual scan, scheduled scan status, finding triage, report/export and sign-out.

Record browser/assistive-technology versions, route, viewport, outcome and evidence for each check. Do not mark Phase 5 UI acceptance criteria complete until the route matrix is reviewed and critical regressions are fixed.
