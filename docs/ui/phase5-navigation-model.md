# Phase 5 navigation and page model

## Proposed navigation

- One persistent left navigation rail for Portfolio, Systems, Objectives and Scan activity. On mobile it becomes one drawer, not a second competing navigation.
- Portfolio is the landing page and combines the system inventory, ranked health, one portfolio trend, priority risks and objective progress. Overview and My Applications must not show conflicting totals.
- System Summary is the single-system landing page with one overall health score, one trend and objective status.
- System Summary has four linkable quality domains: Security, Maintainability, Architecture and Open source. Tabs change the content panel without duplicating page-level navigation.
- Add system belongs on Portfolio. The finished flow validates access, registers the target and shows scan progress and errors.
- Keep the skip link, visible keyboard focus, 360px layout and reduced-motion support.

## UX mock-up

Open `/phase5-ux-preview.html` in a running SecGuard deployment. The Portfolio and System Summary views are clickable; tabs, system navigation, mobile drawer and add-system dialog are interactive. All displayed data is illustrative. No live scan or persistent action is performed.

## Approval gate

Issue #210 requires product-owner approval or requested changes before implementation of the Portfolio and System Summary redesign. Do not merge implementation work for #211 and #212 until that approval is recorded. This preview is a decision artifact, not a claim that the redesign is complete.
