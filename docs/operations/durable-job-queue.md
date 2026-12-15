# Durable scan queue implementation notes

## Current implementation boundary

`backend/storage/jobs.py` provides the PostgreSQL persistence layer. The first runnable integration now includes:

- `POST /api/jobs/url-scan` to enqueue a URL discovery job. Callers must provide an `Idempotency-Key`; only its SHA-256 digest is stored. Credential/PII-like query parameters and fragments are rejected so tokens and personal data are not stored in queue payloads.
- Canonical URL identity is hashed for idempotency and per-target concurrency; reusing an idempotency key for another canonical URL returns `409`.
- `GET /api/jobs/{job_id}` for safe job status, progress and filtered lifecycle events.
- `POST /api/jobs/{job_id}/cancel` for queued cancellation and cooperative cancellation requests.
- `python -m backend.jobs.worker` as a separately deployable worker process. It revalidates target policy at execution time, renews leases, runs URL discovery through the existing analyzer, persists the application result before marking the job terminal, and retries transient failures with bounded attempts/backoff.
- Structured worker lifecycle logs include validated job IDs and originating request IDs.

Queue API authorization currently uses the existing shared scan-scope model. Job ownership, tenant-scoped idempotency and cross-tenant isolation are not yet implemented; these are mandatory gates under Phase 5 multi-tenancy issue #120 and this API must not be treated as tenant-isolated before that work is merged.

The queue and worker require PostgreSQL. The API does not silently fall back to process memory or JSON files. The shared worker registry currently handles ticket synchronisation and URL discovery. Mendix/OutSystems model analysis is not yet dispatched through this worker; GitHub repository scans remain in GitHub Actions with the existing authenticated report-ingestion path. The existing synchronous endpoints remain available during rollout.

## Guarantees implemented in the storage layer

- Idempotent enqueue by (job kind, idempotency key); a duplicate returns the existing job.
- Bounded JSON payloads (64 KiB) so jobs carry references and metadata, not source archives or credentials.
- Durable job states: queued, running, retry_wait, cancel_requested, completed, partial, failed and cancelled.
- Transaction-scoped advisory lock plus `FOR UPDATE SKIP LOCKED` for atomic multi-worker claims.
- Configurable global and per-target active-job ceilings.
- Worker-owned leases and heartbeat renewal; stale leases can be recovered after process loss.
- Bounded attempts, exponential retry delay capped at one hour, safe error codes and lifecycle event records.
- Immediate cancellation for queued work; running jobs accept cancellation requests. The worker observes cancellation after a handler returns; the URL handler does not yet interrupt an in-flight HTTP crawl.
- Safe status and event retrieval; raw exception text and secret-bearing payloads are not used as event metadata.

## Required integration before production enablement

1. Extend the allow-listed worker registry to Mendix and OutSystems model analysis. Never import a handler name from job payload data.
2. Keep GitHub repository scans in GitHub Actions and preserve the existing authenticated report-ingestion path.
3. Extend the authenticated job API to all supported scan types and enforce the same application visibility checks as existing scan endpoints.
4. Add idempotent result ingestion for model/repository jobs before marking jobs terminal; URL discovery already persists the application before completion.
5. Emit enqueue, queue-wait, claim, heartbeat, retry, timeout, cancellation and terminal metrics with request/scan/job correlation IDs, including queue-wait histograms.
6. Add end-to-end tests for worker restart, lease expiry, duplicate enqueue, duplicate result delivery, mixed-target fairness, in-flight cancellation and retry exhaustion.
7. Deploy a separately scaled worker process using `python -m backend.jobs.worker`; configure `SECGUARD_WORKER_CONCURRENCY`, `SECGUARD_WORKER_GLOBAL_LIMIT`, `SECGUARD_WORKER_PER_TARGET_LIMIT`, `SECGUARD_WORKER_POLL_SECONDS`, `SECGUARD_WORKER_LEASE_SECONDS` and `SECGUARD_WORKER_HEARTBEAT_SECONDS` from measured staging load, not arbitrary production guesses.
8. Update the UI so manual and scheduled scans show queued/running/progress/terminal states and never report success before result ingestion.

## Operational safety

- Keep job payloads small and free of tokens, credentials, raw source and personal data.
- Use opaque source references with authorization rechecked by the worker at execution time.
- Use a unique idempotency key derived from the intended scan request; retries must not create duplicate findings or notifications.
- Treat a lost lease as a failed attempt, not proof that the previous worker stopped. Handlers must be idempotent and use bounded external calls.
- Do not enable the queue in production until database connection-pool sizing, worker shutdown, health/readiness, alerts, backup/restore and staging load tests are complete.

## Validation

The unit tests cover argument validation before database access and decoding of driver-returned JSONB values. The CI PostgreSQL integration test exercises idempotent enqueue, atomic claims, per-target concurrency, heartbeat, cooperative cancellation, retry exhaustion, expired-lease recovery and lifecycle-event retrieval. A hard process-kill/restart drill, mixed-portfolio staging load test, real worker handlers and production deployment remain outstanding. The benchmark and rollout criteria are documented in [scan performance baseline](scan-performance-baseline.md).
