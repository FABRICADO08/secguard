# New Scan: OutSystems model upload

The New Scan page accepts OutSystems model exports as JSON. The browser validates the selected file before enabling analysis:

1. The filename must end in `.json`.
2. The file must parse as JSON.
3. The JSON root must be an object (not an array or scalar).

The browser-side check is an early usability guard, not a security boundary. The server must continue to validate file size, JSON structure, model semantics and authorization independently.

## User experience

- The file picker is keyboard reachable and labelled.
- The selected filename and approximate size are announced.
- Invalid extension or malformed JSON produces an actionable error and keeps Analyze disabled.
- Users can remove the selected file and choose another.
- Analysis disables duplicate submissions and announces that upload/analysis is in progress.
- Reduced-motion preferences disable the animated progress treatment.
- The picker and controls stack on narrow mobile screens.

## Regression coverage

The Playwright test in `tests/e2e/browser-smoke.spec.js` exercises the upload at 360px, verifies malformed JSON is rejected, verifies valid JSON enables analysis, checks the multipart request and confirms success feedback without horizontal overflow.

## Manual verification

1. Open **New Scan** at desktop width and at 360px.
2. Choose a non-JSON file; confirm Analyze remains disabled.
3. Choose malformed JSON; confirm the validation error is announced.
4. Choose a valid OutSystems JSON object; confirm the filename and ready state appear.
5. Remove the file; confirm Analyze is disabled and the empty state returns.
6. Upload a valid model; confirm duplicate submissions are disabled while processing and a clear result or error is announced.
