# Standing Engineering Governance Guide — Invoise RJ

All pull requests targeting `main` must pass the **Invoise RJ Verification Gate** (`.github/workflows/invoise-rj-verification-gate.yml`) and satisfy the **4-Layer 100% Production Standard** documented in `docs/engineering/verification.md` and `AGENTS.md`:

1. **Layer 1:** Real SQL migrations, Eloquent models, and live DB repositories (zero in-memory runtime adapters).
2. **Layer 2:** Real cryptography (`HMAC-SHA256`, `AES-256-GCM`, `SHA-256`, `hash_equals`), per-tenant isolation, idempotency, optimistic locking (`409`), and immutable quota accounting.
3. **Layer 3:** Fail-closed `InvoiseAuthGuard` (DB SHA-256 API key lookup or verified Laravel session; zero trust in raw identity/role headers) + dedicated validated REST routes and exact roadmap slug aliases.
4. **Layer 4:** Mounted interactive CRUD UI page in `routes/web.php` + comprehensive positive and negative PHPUnit regression tests with zero skips.

**Tracker Safety:** Always use `Part of #1` or `Part of #2` — never `Closes #1` or `Fixes #2`.
