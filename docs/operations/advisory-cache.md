# Advisory cache operations

SecGuard caches successful OSV query batches for 6 hours and individual OSV vulnerability records for 24 hours. Cache keys are SHA-256 hashes of canonical query payloads or advisory identifiers; raw package metadata is stored only in cache values, not in keys.

With Postgres configured, cache entries are shared across web workers and App Service instances. Local/file-backed development uses a file protected by a process-local thread lock and is not a distributed cache. Cache misses and source failures never become clean vulnerability results; the existing OSV coverage status continues to report unavailable or partial data.

Operators can invalidate one entry with `backend.storage.advisory_cache.invalidate(cache_key)`, clear the complete cache with `invalidate()`, and remove expired entries with `prune()`. Invalidation causes the next scan to re-query OSV. Cache hit/miss counts are included in the OSV source status for scan diagnostics.
