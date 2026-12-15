# Durable scan queue implementation notes

## Current implementation boundary

`backend/storage/jobs.py` provides the PostgreSQL persistence primitives for the Phase 5 worker queue. It is deliberately not wired into scan routes yet: scan requests must not be acknowledged as queued until the worker runner, route contract, status UI, result-ingestion handoff and production deployment are integrated and tested together.

The queue is available only when SecGuard's Postgres storage is configured. It does not silently fall back to process memory or JSON files.

## Guarantees implemented in the storage layer

- Idempotent enqueue by (job kind, idempotency key); a duplicate returns the existing job.
- Bounded JSON payloads (64 KiB) so jobs carry references and metadata, not source archives or credentials.
- Durable job states: queued, running, retry_wait, cancel_requested, completed, partial, failed and cancelled.
- Transaction-scoped advisory lock plus `FOR UPDATE SKIP LOCKED` for atomic multi-worker claims.
- Configurable global and per-target active-job ceilings.
- Worker-owned leases and heartbeat renewal; stale leases can be recovered after process loss.
- Bounded attempts, exponential retry delay capped at one hour, safe error codes and lifecycle event records.
- Cooperative cancellation for running work and immediate cancellation for queued work.
- Safe status and event retrieval; raw exception text and secret-bearing payloads are not used as event metadata.

## Required integration before production enablement

1. Add a dedicated worker entry point with an allow-listed job-kind registry. Never import a handler name from job payload data.
2. Move URL discovery, Mendix and OutSystems analysis into worker handlers. Keep GitHub repository scans in GitHub Actions and preserve the existing authenticated report-ingestion path.
3. Add authenticated enqueue, status, progress and cancellation APIs. Enforce the same application visibility checks as existing scan endpoints.
4. Persist result references and ingest findings idempotently before marking jobs terminal.
5. Emit enqueue, queue-wait, claim, heartbeat, retry, timeout, cancellation and terminal metrics with request/scan/job correlation IDs.
6. Add end-to-end tests for worker restart, lease expiry, duplicate enqueue, duplicate result delivery, mixed-target fairness, cancellation and retry exhaustion.
7. Deploy a separately scaled worker process and configure global/per-target limits from measured staging load, not arbitrary production guesses.
8. Update the UI so manual and scheduled scans show queued/running/progress/terminal states and never report success before result ingestion.

## Operational safety

- Keep job payloads small and free of tokens, credentials, raw source and personal data.
- Use opaque source references with authorization rechecked by the worker at execution time.
- Use a unique idempotency key derived from the intended scan request; retries must not create duplicate findings or notifications.
- Treat a lost lease as a failed attempt, not proof that the previous worker stopped. Handlers must be idempotent and use bounded external calls.
- Do not enable the queue in production until database connection-pool sizing, worker shutdown, health/readiness, alerts, backup/restore and staging load tests are complete.

## Validation

The unit tests cover argument validation before database access and decoding of driver-returned JSONB values. The CI PostgreSQL integration test exercises idempotent enqueue, atomic claims, per-target concurrency, heartbeat, cooperative cancellation, retry exhaustion, expired-lease recovery and lifecycle-event retrieval. A hard process-kill/restart drill, mixed-portfolio staging load test, real worker handlers and production deployment remain outstanding. The benchmark and rollout criteria are documented in [scan performance baseline](scan-performance-baseline.md).
