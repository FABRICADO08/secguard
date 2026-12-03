# Data inventory and baseline retention

This inventory describes data SecGuard stores or processes. Customer-specific legal basis, data residency, retention periods and response deadlines remain the responsibility of the organisation operating the service.

| Data category | Purpose | Sensitivity | Storage location | Deletion/retention treatment |
| --- | --- | --- | --- | --- |
| Application identity, target URLs and repository metadata | Portfolio and scan targeting | Customer confidential; may identify systems | Postgres applications table or data/applications/{id}/application.json | Removed by application deletion; backup tombstones reapplied after restore |
| Scan results, findings, code/configuration evidence and generated artefacts | Security analysis and remediation | High; may contain proprietary code paths or vulnerability evidence | Postgres findings table and data/applications/{id}/ | Removed with application and its application directory |
| Finding workflow, owners, reasons and history | Remediation accountability | Confidential; may contain employee identifiers | Postgres finding_triage or data/finding_triage.json | Removed by system-key cleanup when the application is deleted |
| Custom application names and team/business-unit assignments | Portfolio organisation | Business confidential | Postgres application_names/portfolio_settings or data/*.json | Repository name and application references removed on deletion |
| GitHub OAuth sessions | Authentication and repository access | Restricted; provider access/refresh tokens | Postgres sessions or data/sessions | Expire/revoke through logout, account removal or credential-compromise response; never export raw tokens |\n| API-key records and integration configuration | API authentication and external integrations | Restricted; key hashes, scopes, provider settings and external identifiers | Postgres API-key records or data/API-key files; deployment secrets in environment/Key Vault | Revoke keys and rotate external credentials; application deletion does not revoke service-wide credentials |\n| Ticket and webhook metadata | Remediation synchronization and delivery deduplication | Confidential; may identify users, repositories and findings | Postgres or data-backed ticket synchronization state | Remove application/finding references with deletion; retain only minimal security delivery evidence where required |\n| Generated application and portfolio reports | On-demand security reporting | Confidential; derived from application findings and portfolio state | Generated in memory and returned as PDF responses; not persisted by report routes | Regenerate only while source records exist; no stored PDF copy to delete |\n| Privacy deletion events and legal holds | Deletion accountability and preservation exceptions | Confidential; request IDs, application IDs, actors, reasons and status | Postgres privacy_deletion_events/privacy_legal_holds or data/privacy JSONL/JSON files | Append-only deletion events; legal holds remain until explicitly released and audited |
| Audit events | Security accountability and incident investigation | Confidential; actor and request metadata | Postgres audit_log or data/audit/audit.jsonl | Append-only; not deleted by scan retention; exceptions require data-controller approval and controlled DBA process |
| Operational logs and telemetry | Reliability and incident response | May include actor, route and request ID; secrets must be excluded | Hosting logs / Application Insights | Apply hosting-provider retention and access policy |
| Backups and restore evidence | Disaster recovery | High; contains copies of application and audit data | Encrypted external backup store and workflow drill artifacts | Expire under approved schedule; replay external deletion tombstones before reopening restored service |

## Baseline retention schedule (product default v1.0)

| Category | Proposed period | Rule |
| --- | --- | --- |
| Historical scans and findings | 90 days | Keep each system's newest scan; remove older history after 90 days |
| Active application inventory | While registered | Delete on validated customer/application deletion request |
| OAuth sessions | Provider/session expiry | Revoke on logout, account removal or suspected credential compromise |
| Operational logs | 30 days | Hosting retention; no secrets or request bodies |
| Audit events | 12 months | Preserve append-only unless a documented legal/privacy exception is approved |
| Backup snapshots | 35 days minimum | Encrypted nightly backup; expire after the approved recovery window |
| Restore drill evidence | 90 days | Retain non-sensitive checksums and outcome manifests only |

Approval boundary: this schedule is the SecGuard product baseline, not a legal determination or a substitute for a customer data controller's approval. The repository owner adopts these defaults for the product through the merge of the implementing pull request; each production operator must record local privacy/data-owner approval, lawful basis, data residency and any stricter statutory retention before enabling automated deletion. Production currently defaults scan retention to disabled (0 = keep indefinitely); set SECGUARD_SCAN_RETENTION_DAYS=90 only after local approval. Audit evidence remains append-only for the 12-month baseline; any legal/privacy exception requires a separately approved, auditable process.

## Legal holds and deletion requests

Legal holds are scoped to one application and require a unique hold ID, reason and administrator action. While an active hold exists, deletion is refused. Release is a separately authenticated, audited action. Deletion uses a stable request ID, records started/partial/completed events, and can be safely retried after partial failures. A completed request removes application and findings, app-scoped files/evidence, finding triage, team references and display-name overrides. Audit evidence is retained as an accountability record.

Export the deletion register and retain it outside the database and backup provider. After restoring an older backup, replay its started, partial and completed tombstones with scripts/replay_privacy_deletions.py before returning traffic. The replay command must report zero failures; unresolved partial deletions block reopening the service.
