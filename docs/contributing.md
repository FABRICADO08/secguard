# Contributing to SecGuard

## Development setup

SecGuard requires Python 3.12 for the supported CI configuration.

~~~bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux:
source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-dev.txt
~~~

Run the same deterministic checks used by CI:

~~~bash
python -m pytest -q --cov=backend --cov-branch --cov-report=term-missing:skip-covered
python -m ruff check --select E4,E7,E9,F --ignore E402 backend tests
npx --yes eslint@9.39.1 frontend/js/*.js
python -m backend.repository scan . --offline --output /tmp/secguard-self-scan.json
~~~

ESLint targets the classic browser scripts with syntax and correctness rules. `no-undef` is intentionally disabled because the pages share globals across separately loaded script files; ESLint analyses each file independently and would otherwise report valid cross-file references as undefined. The offline self-scan must report no security or quality findings. It deliberately avoids live registry, advisory and GitHub calls. Coverage is reported in CI; do not add a global percentage gate until the baseline and high-risk branch gaps have been reviewed.

See the [testing matrix](testing-matrix.md) for existing subsystem, platform and ecosystem fixtures.

## Adding a generic web rule

1. Choose the correct module under `backend/rules/generic/` and follow the existing `Rule`/rule-function pattern.
2. Make the rule consume the supplied `ScanContext`; do not make an unbounded network request from a rule.
3. Return a normalized finding with a stable ID, useful description, severity, confidence, recommendation, evidence and references.
4. Register the rule through the generic package's `rules()` aggregation so it appears in `default_rules()`.
5. Add positive, negative and suppression tests. Include unavailable-response or partial-evidence tests where relevant.
6. Assert the rule appears once in `GET /api/rules` and that its emitted finding contains the expected evidence.

## Adding a platform parser or rule

- Keep parsing separate from analysis: parsers should normalize source exports into platform model objects; analyzers should evaluate those objects.
- Treat missing optional fields and unknown future fields safely. Reject malformed top-level input with a controlled validation error rather than an unhandled exception.
- Add small synthetic fixtures for edge cases and a sanitized real-export fixture where licensing/privacy permits.
- Add rule metadata to the platform `findings.py` catalogue, including severity, confidence, rationale, evidence and remediation.
- Test both the parser and the HTTP upload/analyze contract.

## Adding a repository scanner feature

- Add manifest parsing and ecosystem normalization under `backend/repository/`; use deterministic fake registry/advisory responses in tests.
- Keep source, history-secret and infrastructure checks offline-capable. Never put a live credential in a fixture.
- For new IaC rules, add positive, negative, suppression and end-to-end report/SARIF tests.
- Preserve report schema compatibility and add migration/ingest tests when stored data changes.

## Storage and schema changes

- Keep callers on the storage module interfaces; do not make route code depend directly on a storage backend.
- Add a new numbered entry to `MIGRATIONS` in `backend/storage/db.py`. Never edit a migration that may already have run in production.
- Test both file-backed behaviour and the Postgres adapter/fake connection contract where the feature applies.
- Document backup/restore implications and retention/deletion behaviour.

## Pull-request checklist

- [ ] Scope and acceptance criteria are clear.
- [ ] Tests cover positive, negative, malformed and relevant failure paths.
- [ ] Offline CI and self-scan pass.
- [ ] Rule catalogue and [testing matrix](testing-matrix.md) are updated when applicable.
- [ ] API/OpenAPI and user/operator documentation are updated when contracts change.
- [ ] No secrets, customer exports or private scan data are committed.
- [ ] Database migrations are additive and tested.
