# Durable background worker

## Runtime

Run the worker as a separate process from the request-serving Flask/Gunicorn process:

```bash
python -m backend.jobs.worker
```

The worker requires PostgreSQL. It refuses to start when the durable database backend is not configured; it does not fall back to in-memory work. The worker polls the shared `scan_jobs` queue, recovers expired leases, claims work with the database concurrency controls, and runs only registered handler kinds. Unknown kinds are terminally rejected instead of being imported or executed dynamically.

## Configuration

| Setting | Default | Meaning |
| --- | ---: | --- |
| `SECGUARD_WORKER_CONCURRENCY` | 2 | Maximum local worker threads (1–16) |
| `SECGUARD_WORKER_GLOBAL_LIMIT` | 4 | Maximum active jobs across all worker instances (1–64) |
| `SECGUARD_WORKER_PER_TARGET_LIMIT` | 1 | Maximum active jobs for one target |
| `SECGUARD_WORKER_POLL_SECONDS` | 3 | Idle queue poll interval (1–60 seconds) |
| `SECGUARD_WORKER_LEASE_SECONDS` | 120 | Claim lease (15–3600 seconds) |
| `SECGUARD_WORKER_HEARTBEAT_SECONDS` | 30 | Lease renewal interval; must be no more than half the lease |

The PostgreSQL claim path enforces the global and per-target limits across instances. Keep the configured worker concurrency no higher than the deployment's available CPU/memory budget and tune the global cap only after representative load testing.

## Handler and lifecycle guarantees

The initial registered handler is `ticket_sync`. It loads the application and findings from shared storage, performs the existing ticket synchronisation, and records completed/partial/failed outcomes. New handler kinds must be explicitly registered and must validate all persisted references before accessing data. Worker logs and telemetry carry the job ID and originating request ID; payloads, source code, credentials and finding evidence are not logged.

A worker heartbeats while a handler runs. Process loss leaves the lease to expire; a surviving worker recovers expired jobs and applies bounded retry policy. Cancellation is persisted and signalled to the running execution loop; handlers that perform long external operations must add cooperative cancellation checkpoints before being advertised as cancellable end-to-end.

## Deployment gate

Deploy the worker as a separately supervised process/container using the same release artifact and PostgreSQL connection as the web service. Configure restart-on-failure, graceful SIGTERM shutdown, resource limits and a health/heartbeat monitor. Do not enable durable ticket-sync enqueue in a production deployment until at least one worker instance is running. The repository's Azure web-app workflow deploys the web process; worker infrastructure and its production health alert still need to be provisioned for the target environment. This PR does not yet move URL, Mendix, OutSystems, hybrid or repository scans into the worker queue and does not close Phase 5 issue #124.

## Validation boundary

Unit tests exercise handler registration, success/failure persistence, correlated lifecycle events and startup validation. PostgreSQL queue integration tests exercise atomic multi-worker claims, idempotency, concurrency limits, heartbeat, cancellation, retries and expired-lease recovery. A production-like worker restart drill, mixed scan portfolio load test, scan-handler integration and production deployment remain required before the scan-scaling acceptance criteria are complete.
