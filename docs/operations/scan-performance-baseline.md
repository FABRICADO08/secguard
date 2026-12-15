# Scan performance baseline and queue decision

## Purpose

Phase 5 requires evidence before selecting concurrency and queue limits. This baseline measures deterministic offline workloads for Mendix model analysis, OutSystems model analysis and repository scanning. It records warm steady-state latency (mean, p50, p95 and max) plus Python-managed peak allocations.

Run locally:

```bash
python scripts/benchmark_scan_pipeline.py --repeat 3 --output artifacts/scan-performance.json
```

The Scan performance baseline workflow runs on demand, on relevant pull requests and when scanner code or fixtures change on main. It uploads scan-performance.json as a 30-day artifact. Compare results only when Python version, runner class, fixture sizes and repeat count are comparable.

## What the baseline does and does not measure

- Mendix and OutSystems use checked-in representative model fixtures and the same analyzer entry points used by the application.
- Repository scanning creates a temporary 42-file repository and runs offline with Git-history scanning disabled, so no external advisory or source-control latency is included.
- The benchmark is a repeatable local execution baseline, not a production capacity claim.
- tracemalloc excludes native allocations and process RSS.
- Network-bound URL scans, external advisory providers, real Mendix/OutSystems export sizes, concurrent tenants and database contention require a separately approved staging load test. Do not infer their capacity from fixture results.

## Queue architecture decision criteria

The production queue must use the existing PostgreSQL database as its durable source of truth. The implementation should use transactional claims (FOR UPDATE SKIP LOCKED or an equivalent atomic claim), not an in-memory-only queue.

Required job record:
- immutable job ID, application/tenant scope, scan type, idempotency key and bounded input reference;
- state: queued, running, retry_wait, completed, partial, failed, cancel_requested or cancelled;
- attempt count, maximum attempts, next-attempt time, lease owner/expiry and heartbeat;
- progress counters, correlation ID, safe result reference and structured error category;
- created/started/finished timestamps and an append-only lifecycle event trail.

Required worker behavior:
- execute long-running URL, Mendix, OutSystems and hybrid analysis outside HTTP request-serving threads; repository CI scans remain in GitHub Actions and report through the existing ingestion path;
- enforce a configurable global concurrency ceiling and a per-application/target ceiling, with oldest-first fairness between targets;
- use bounded exponential backoff with jitter for retryable failures, a terminal failed state for non-retryable failures, and idempotent persistence so retries do not duplicate findings;
- renew leases/heartbeats, recover expired running jobs after process restarts, and enforce per-job timeouts;
- support cancellation before execution and cooperative cancellation during execution;
- expose status/progress and safe failure reasons to the API and UI without returning secrets or raw source payloads;
- emit queue depth, queue wait, execution duration, retries, timeouts, cancellations and dead-letter counts with scan/job correlation IDs.

## Rollout gates

1. Capture and retain a baseline artifact for the current main and representative larger fixtures.
2. Run a staging load test at increasing concurrency; record p50/p95/p99 latency, peak RSS, database connections, queue wait, retry rate and error rate.
3. Select global/per-target limits from measured resource saturation, not arbitrary defaults.
4. Enable the worker behind a production configuration flag; verify recovery after worker termination and App Service restart.
5. Keep synchronous compatibility during rollout, then move UI/manual/scheduled scan triggers to the durable job API only after status polling, cancellation and result ingestion are verified.
6. Do not close Phase 5 queue acceptance until load, fairness, restart recovery, idempotency and cancellation tests pass.