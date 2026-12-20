import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { validatePrBody, validateDiff, validateTestReport } from './verify-pr-evidence.mjs';

const VALID_PR_BODY = `## Summary
Part of #1 (R20-F01..R20-F05)

## Acceptance Evidence
| Layer | Path | Proof |
| :--- | :--- | :--- |
| Layer 1 | database/migrations/ | SQLite migration verified |

## Negative-Case & Before-Fix Proof
Verified 401 on spoofed headers, 403 on cross-tenant access and forbidden roles, 409 on stale expected_version, and 429 on rate-limit exhaustion.

## Exact Verification Commands & Results
\`\`\`bash
./vendor/bin/phpunit --log-junit report.xml
\`\`\`

## Checklist
- [x] Layer 1 complete
- [x] Layer 2 complete
- [x] Layer 3 complete
- [x] Layer 4 complete
- [x] Zero skipped tests
- [x] PHPStan Level 5 zero errors
- [x] PHPUnit 100% pass
- [x] Uses Part of #1
`;

describe('verify-pr-evidence', () => {
  it('accepts a complete valid PR body', () => {
    const errors = validatePrBody(VALID_PR_BODY);
    assert.deepEqual(errors, []);
  });

  it('rejects auto-close keywords targeting master trackers #1 and #2', () => {
    const bad = VALID_PR_BODY.replace('Part of #1', 'Closes #1');
    const errors = validatePrBody(bad);
    assert.ok(errors.some((e) => e.includes('Forbidden auto-close keyword')));
  });

  it('rejects unchecked checklist items', () => {
    const bad = VALID_PR_BODY.replace('- [x] Layer 1 complete', '- [ ] Layer 1 complete');
    const errors = validatePrBody(bad);
    assert.ok(errors.some((e) => e.includes('unchecked')));
  });

  it('rejects spoofable raw identity headers in API controllers', () => {
    const diff = [
      '+++ b/app/Http/Controllers/BillingController.php',
      "+$roles = $request->header('x-actor-roles');",
    ].join('\n');
    const errors = validateDiff(diff);
    assert.ok(errors.some((e) => e.includes('spoofable identity/role header')));
  });

  it('rejects FNV-1a and MD5 placeholder hashes in source files', () => {
    const diff = [
      '+++ b/app/Services/SealService.php',
      '+$seal = md5($payload);',
    ].join('\n');
    const errors = validateDiff(diff);
    assert.ok(errors.some((e) => e.includes('non-cryptographic placeholder hash')));
  });

  it('rejects skipped tests and continue-on-error in diffs', () => {
    const diff = [
      '+++ b/tests/Feature/SampleTest.php',
      '+$this->markTestSkipped("flaky");',
      '+++ b/.github/workflows/ci.yml',
      '+    continue-on-error: true',
    ].join('\n');
    const errors = validateDiff(diff);
    assert.equal(errors.length, 2);
  });

  it('accepts valid JSON and JUnit XML test reports and rejects empty/failing/skipped ones', () => {
    assert.deepEqual(validateTestReport(JSON.stringify({ tests: 24, failures: 0, errors: 0, skipped: 0, success: true })), []);
    assert.deepEqual(validateTestReport('<testsuites><testsuite name="all" tests="12" failures="0" errors="0" skipped="0"></testsuite></testsuites>'), []);

    assert.ok(validateTestReport(JSON.stringify({ tests: 0, failures: 0, skipped: 0 })).length > 0);
    assert.ok(validateTestReport(JSON.stringify({ tests: 10, failures: 1, skipped: 0 })).length > 0);
    assert.ok(validateTestReport(JSON.stringify({ tests: 10, failures: 0, skipped: 2 })).length > 0);
    assert.ok(validateTestReport('<testsuites><testsuite name="all" tests="10" failures="0" errors="1" skipped="0"></testsuite></testsuites>').length > 0);
  });
});
