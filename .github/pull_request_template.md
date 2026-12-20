## Summary
Part of #<tracker> (<FEATURE_IDs>)

> **Tracker Safety:** Never use `Closes #1`, `Fixes #1`, `Closes #2`, or `Fixes #2` on master roadmap tracker issues. Keep incomplete PRs in **Draft**.

## Acceptance Evidence

| Requirement / Layer | Implementation Path | Verification Proof |
| :--- | :--- | :--- |
| Layer 1: SQL Migration & Live DB Repository | | |
| Layer 2: Domain Logic, Real Crypto & Resilience | | |
| Layer 3: Fail-Closed Auth & Dedicated Routes | | |
| Layer 4: Mounted Interactive CRUD UI & Tests | | |

## Negative-Case & Before-Fix Proof
- Document the failing/negative cases verified (400/422 validation, 401 unauthenticated/spoofed headers, 403 cross-tenant/forbidden role, 409 optimistic version conflict, 429 rate-limit/quota exhaustion).

## Exact Verification Commands & Results
```bash
# Paste exact commands and pass counts here
```

## Checklist
- [ ] Layer 1: Normalized SQL migrations, Eloquent models, and live DB repositories (zero in-memory runtime adapters)
- [ ] Layer 2: Real cryptography (`SHA-256`/`HMAC-SHA256`/`AES-256-GCM`), idempotency, optimistic locking (`409`), and per-tenant isolation
- [ ] Layer 3: Fail-closed `InvoiseAuthGuard` wiring (zero trust in raw identity/role headers) + dedicated validated REST routes & slug aliases
- [ ] Layer 4: Mounted interactive CRUD UI page + positive and negative PHPUnit regression tests
- [ ] Zero skipped tests (`markTestSkipped`, `it.skip`, `test.skip`) and zero `continue-on-error: true`
- [ ] PHP syntax lint + PHPStan Level 5 passed with 0 errors
- [ ] PHPUnit full suite passed (0 failures, 0 skips) and validated via `verify-pr-evidence.mjs`
- [ ] Commit messages and PR body use `Part of #<tracker>` (never `Closes #` / `Fixes #` on master trackers)
