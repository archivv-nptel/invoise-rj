# Invoise RJ Engineering Controls Inventory

## In-Repo Automated Controls

| Control | Path | Purpose | Enforcement |
| :--- | :--- | :--- | :--- |
| Two-Job Verification Gate | `.github/workflows/invoise-rj-verification-gate.yml` | Runs Policy Gate + Verification Gate on `pull_request`, `push` to `main`, and `workflow_dispatch` with pinned SHA actions & `harden-runner`. | Required CI check (`Invoise RJ Verification Gate`) |
| Fail-Closed Evidence Validator | `scripts/ci/verify-pr-evidence.mjs` | Rejects missing PR template evidence, tracker auto-close keywords, skipped tests, spoofable identity headers, non-crypto hashes, and failing/empty test reports. | CI Policy & Verification Jobs |
| Centralized Auth Guard | `app/Security/InvoiseAuthGuard.php` | Fail-closed DB SHA-256 API key & session auth, tenant isolation, RBAC, `Cache-Control: no-store`. | Runtime API middleware + PHPUnit regression tests |
| PR Template | `.github/pull_request_template.md` | Enforces Acceptance Evidence table, before-fix/negative proof, exact commands, and `Part of #<tracker>`. | Validated by `verify-pr-evidence.mjs` |
| Code Ownership | `CODEOWNERS` | Requires owner review on workflows, CI scripts, engineering docs, auth guard, and contributor standards. | GitHub Branch Protection |

## Host-Side Activation Commands

Run from an authenticated local checkout (`gh auth login`):

```bash
bash ci/protect-main.sh archivv-nptel/invoise-rj
bash ci/install-standing-guide.sh archivv-nptel/invoise-rj
```
