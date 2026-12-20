# Invoise RJ Engineering Verification Standard

Every pull request targeting `main` MUST satisfy the **4-Layer 100% Production Completion Standard** and pass the automated two-job verification gate (`.github/workflows/invoise-rj-verification-gate.yml`).

## 1. Local & CI Baseline Verification Commands

```bash
# 1. PHP syntax lint across all changed PHP files
find app config database routes tests -name '*.php' -print0 | xargs -0 -n1 php -l

# 2. Static analysis (PHPStan / Larastan Level 5 — 0 errors)
./vendor/bin/phpstan analyse --memory-limit=2G --no-progress

# 3. Node PR evidence validator unit tests
node --test scripts/ci/verify-pr-evidence.test.mjs

# 4. PHPUnit test suites with JUnit/JSON report generation
./vendor/bin/phpunit --log-junit /tmp/phpunit-report.xml

# 5. Fail-closed PR evidence & test report verification gate
node scripts/ci/verify-pr-evidence.mjs --test-report /tmp/phpunit-report.xml
```

## 2. 4-Layer 100% Production Completion Checklist

1. **Layer 1 — Real Persistence & SQL Migrations:** Every feature ships normalized Laravel SQL migrations (`database/migrations/`), Eloquent models with composite `(tenant_id, ...)` indexes and optimistic `version` columns, and live DB/Eloquent repository classes. Zero volatile in-memory `array`/`Map` adapters in production routes.
2. **Layer 2 — Domain Logic, Real Cryptography & Protocol Plumbing:** Real standard cryptography (`hash_hmac('sha256')`, `openssl_encrypt(..., 'aes-256-gcm')`, `hash('sha256')`, `hash_equals`), strict per-tenant isolation, `Idempotency-Key` deduplication, optimistic locking (`expected_version` -> `409`), immutable usage/quota ledgers, cascading deletes preventing resurrection, server-measured latency, DAG cycle checks, and CloudEvents 1.0 envelopes / SSE streams where specified.
3. **Layer 3 — Fail-Closed Server-Side Auth & Dedicated Validated Routes:** Every route authenticates via `InvoiseProdAuthMiddleware` + `InvoiseAuthGuard` (DB SHA-256 `invoise_api_keys` lookup or verified Laravel session; zero trust in raw `x-tenant-id`, `x-actor-id`, `x-actor-roles`, or `x-actor-permissions`). Each feature exposes its own dedicated validated REST route plus any exact roadmap slug alias. Responses include `Cache-Control: no-store` and enforce `400`/`422`, `401`, `403`, `409`, `429`, `200`/`201`.
4. **Layer 4 — Mounted Interactive CRUD UI & Regression Tests:** Every batch mounts an interactive Blade/JS CRUD console under `routes/web.php` wired to authenticated `fetch()` endpoints (loading, empty, error, degraded, success states) and ships positive + negative PHPUnit tests covering live SQLite repositories, auth fail-closed checks, route contracts, and security invariants.

## 3. Tracker Safety Rule

Never use `Closes #1`, `Fixes #1`, `Resolves #1`, `Closes #2`, `Fixes #2`, or `Resolves #2` on master roadmap tracker issues. Always reference `Part of #<tracker> (<FEATURE_IDs>)`.
