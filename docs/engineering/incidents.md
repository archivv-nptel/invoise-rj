# Invoise RJ Engineering Incidents & Root-Cause Catalog

This catalog records concrete defects identified during the full live repository and open-PR audit (`archivv-nptel/invoise-rj`, Issues `#1` & `#2`, Open PRs `#4`–`#23`) and the permanent controls implemented to prevent recurrence.

| ID | Category | Root Cause Identified | Affected Scope | Permanent Prevention Control |
| :--- | :--- | :--- | :--- | :--- |
| `INC-001` | Persistence | Volatile in-memory PHP arrays used as runtime repository adapters instead of real SQL migrations and Eloquent DB repositories. | Open PRs `#4`, `#5`, `#7`–`#9`, `#11`–`#22` | Layer 1 mandates Laravel SQL migrations + Eloquent models + SQLite/SQL repository tests; verified per batch. |
| `INC-002` | Security / Auth | Production routes accepted unverified `X-Tenant-Id` / `X-Actor-Id` / role headers or bypassed DB-backed credential verification. | Legacy sidecar/v2 API routes | Centralized `App\Security\InvoiseAuthGuard` + `InvoiseProdAuthMiddleware` requiring DB SHA-256 API key or verified session; `verify-pr-evidence.mjs` rejects spoofable header reads. |
| `INC-003` | UI / Usability | Feature batches lacked mounted interactive CRUD UI pages wired into `routes/web.php`. | Open PRs `#4`–`#22` | Layer 4 mandates mounted interactive CRUD consoles in `routes/web.php` + Blade/JS views with authenticated `fetch()`. |
| `INC-004` | Cryptography | Risk of weak/non-cryptographic placeholder hashes (FNV-1a/MD5) or hardcoded signing secrets in runtime handlers. | Audit baseline | `App\Security\InvoiseCrypto` enforces `hash_hmac('sha256')`, `openssl_encrypt` AES-256-GCM, `hash_equals`, and validated `config('invoise_security.signing_secret')`; blocked by `verify-pr-evidence.mjs`. |
| `INC-005` | CI / Governance | No fail-closed PR evidence validator or pinned two-job GitHub Actions verification gate enforcing JSON/JUnit test reports and tracker safety. | `.github/workflows/` | Added `.github/workflows/invoise-rj-verification-gate.yml`, `scripts/ci/verify-pr-evidence.mjs`, `CODEOWNERS`, and `.github/pull_request_template.md`. |
