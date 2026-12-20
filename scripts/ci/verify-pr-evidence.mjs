#!/usr/bin/env node
/**
 * Fail-closed PR Evidence, Diff, and Test Report Validator for Invoise RJ.
 *
 * Supports:
 *   --pr-body <file>      Validates PR template sections, checklist, negative proof, and tracker safety.
 *   --diff <file>         Validates added lines against skipped tests, continue-on-error, TODO/FIXME,
 *                         spoofable identity/role headers, and non-cryptographic placeholder hashes.
 *   --test-report <file>  Validates JSON or JUnit XML test reports (non-empty, 0 failures, 0 errors, 0 skips).
 */

import fs from 'node:fs';
import process from 'node:process';

const MASTER_TRACKERS = ['1', '2'];

export function validatePrBody(content) {
  const errors = [];
  const requiredSections = [
    '## Summary',
    '## Acceptance Evidence',
    '## Negative-Case & Before-Fix Proof',
    '## Exact Verification Commands & Results',
    '## Checklist',
  ];

  for (const section of requiredSections) {
    if (!content.includes(section)) {
      errors.push(`Missing required PR section: "${section}"`);
    }
  }

  // Unchecked checklist items
  if (/^\s*-\s*\[\s\]\s+/m.test(content)) {
    errors.push('PR checklist contains unchecked item(s) ("- [ ]"). Keep incomplete PRs in Draft.');
  }

  // Must have at least 8 checked checklist items
  const checkedItems = content.match(/^\s*-\s*\[[xX]\]\s+/gm) || [];
  if (checkedItems.length < 8) {
    errors.push(`Expected at least 8 checked checklist items, found ${checkedItems.length}.`);
  }

  // Reject auto-close keywords on master tracker issues
  for (const tracker of MASTER_TRACKERS) {
    const closePattern = new RegExp(`\\b(?:close|closes|closed|fix|fixes|fixed|resolve|resolves|resolved)\\s+#${tracker}\\b`, 'i');
    if (closePattern.test(content)) {
      errors.push(`Forbidden auto-close keyword targeting master tracker #${tracker}. Use "Part of #${tracker}" instead.`);
    }
  }

  // Require explicit Part of #<tracker> reference
  if (!/\bPart of #\d+\b/i.test(content)) {
    errors.push('Missing "Part of #<tracker>" reference in PR body.');
  }

  // Negative-case proof must be non-trivial
  const negMatch = content.match(/## Negative-Case & Before-Fix Proof([\s\S]*?)(?=## |$)/);
  if (negMatch) {
    const negText = negMatch[1].replace(/<!--[\s\S]*?-->/g, '').trim();
    if (negText.length < 25) {
      errors.push('Negative-Case & Before-Fix Proof section is empty or too short (< 25 chars).');
    }
  }

  return errors;
}

export function validateDiff(diffContent) {
  const errors = [];
  const lines = diffContent.split(/\r?\n/);
  let currentFile = '';

  const isValidatorSelf = (file) =>
    file.includes('scripts/ci/verify-pr-evidence') ||
    file.includes('docs/engineering/') ||
    file.endsWith('.md');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (!line.startsWith('+') || line.startsWith('+++')) {
      continue;
    }
    const added = line.slice(1);
    if (isValidatorSelf(currentFile)) {
      continue;
    }

    // Hidden test skips / focus
    if (/\b(?:it|test|describe)\.(?:skip|only)\s*\(|->markTestSkipped\s*\(|->markTestIncomplete\s*\(/i.test(added)) {
      errors.push(`${currentFile}: Added skipped/focused test construct: ${added.trim()}`);
    }

    // continue-on-error: true in workflows
    if (currentFile.startsWith('.github/workflows/') && /continue-on-error\s*:\s*true/i.test(added)) {
      errors.push(`${currentFile}: Forbidden "continue-on-error: true" in workflow.`);
    }

    // Unresolved TODO/FIXME in source files
    if (/\.(?:php|ts|tsx|js|mjs|vue|blade\.php)$/.test(currentFile) && /\b(?:TODO|FIXME)\b/.test(added)) {
      errors.push(`${currentFile}: Unresolved TODO/FIXME in added source line: ${added.trim()}`);
    }

    // Spoofable raw identity/role headers read in API handlers/controllers/routes
    const isApiHandler =
      (currentFile.includes('Controller') || currentFile.includes('routes/') || currentFile.includes('/api/')) &&
      !currentFile.includes('tests/') &&
      !currentFile.includes('InvoiseAuthGuard');
    if (isApiHandler && /header\s*\(\s*['"]x-(?:actor-roles|actor-permissions|actor-id)['"]/i.test(added)) {
      errors.push(`${currentFile}: Forbidden raw spoofable identity/role header read: ${added.trim()}`);
    }

    // Non-cryptographic placeholder hashes used for seals/signatures/tokens
    if (/\.(?:php|ts|tsx|js|mjs)$/.test(currentFile) && !currentFile.includes('tests/')) {
      if (/\bfnv1a\b|0x811c9dc5|2166136261|\bmd5\s*\(/i.test(added)) {
        errors.push(`${currentFile}: Forbidden non-cryptographic placeholder hash (FNV-1a/MD5): ${added.trim()}`);
      }
    }
  }

  return errors;
}

export function validateTestReport(reportContent) {
  const errors = [];
  const trimmed = reportContent.trim();

  if (!trimmed) {
    return ['Test report file is empty.'];
  }

  // Case 1: JSON report (Vitest/Jest/Custom PHPUnit JSON summary)
  if (trimmed.startsWith('{')) {
    let data;
    try {
      data = JSON.parse(trimmed);
    } catch (err) {
      return [`Invalid JSON test report: ${err.message}`];
    }

    const total = Number(data.numTotalTests ?? data.tests ?? data.total ?? 0);
    const failed = Number(data.numFailedTests ?? data.failures ?? data.failed ?? 0);
    const errored = Number(data.errors ?? 0);
    const skipped = Number(data.numPendingTests ?? data.skipped ?? data.pending ?? 0);
    const success = data.success;

    if (total <= 0) {
      errors.push(`Test report has 0 total tests (total=${total}).`);
    }
    if (failed > 0 || errored > 0) {
      errors.push(`Test report has failures/errors (failed=${failed}, errors=${errored}).`);
    }
    if (skipped > 0) {
      errors.push(`Test report has skipped tests (skipped=${skipped}).`);
    }
    if (success === false) {
      errors.push('Test report explicitly marked success=false.');
    }
    return errors;
  }

  // Case 2: PHPUnit JUnit XML report
  if (trimmed.startsWith('<')) {
    const suiteMatches = [...trimmed.matchAll(/<testsuite\b([^>]*)>/g)];
    if (suiteMatches.length === 0) {
      return ['JUnit XML report contains no <testsuite> elements.'];
    }
    // Use the root testsuite attributes (first match)
    const attrs = suiteMatches[0][1];
    const readAttr = (name) => {
      const m = attrs.match(new RegExp(`\\b${name}="(\\d+)"`));
      return m ? Number(m[1]) : 0;
    };
    const tests = readAttr('tests');
    const failures = readAttr('failures');
    const errorsCount = readAttr('errors');
    const skipped = readAttr('skipped');

    if (tests <= 0) {
      errors.push(`JUnit XML report has 0 tests (tests=${tests}).`);
    }
    if (failures > 0 || errorsCount > 0) {
      errors.push(`JUnit XML report has failures/errors (failures=${failures}, errors=${errorsCount}).`);
    }
    if (skipped > 0) {
      errors.push(`JUnit XML report has skipped tests (skipped=${skipped}).`);
    }
    return errors;
  }

  return ['Unrecognized test report format (expected JSON or JUnit XML).'];
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--pr-body' && argv[i + 1]) {
      args.prBody = argv[++i];
    } else if (argv[i] === '--diff' && argv[i + 1]) {
      args.diff = argv[++i];
    } else if (argv[i] === '--test-report' && argv[i + 1]) {
      args.testReport = argv[++i];
    }
  }
  return args;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = parseArgs(process.argv.slice(2));
  if (!args.prBody && !args.diff && !args.testReport) {
    console.error('Usage: node scripts/ci/verify-pr-evidence.mjs [--pr-body <file>] [--diff <file>] [--test-report <file>]');
    process.exit(2);
  }

  const allErrors = [];
  if (args.prBody) {
    if (!fs.existsSync(args.prBody)) {
      allErrors.push(`PR body file not found: ${args.prBody}`);
    } else {
      allErrors.push(...validatePrBody(fs.readFileSync(args.prBody, 'utf8')));
    }
  }
  if (args.diff) {
    if (!fs.existsSync(args.diff)) {
      allErrors.push(`Diff file not found: ${args.diff}`);
    } else {
      allErrors.push(...validateDiff(fs.readFileSync(args.diff, 'utf8')));
    }
  }
  if (args.testReport) {
    if (!fs.existsSync(args.testReport)) {
      allErrors.push(`Test report file not found: ${args.testReport}`);
    } else {
      allErrors.push(...validateTestReport(fs.readFileSync(args.testReport, 'utf8')));
    }
  }

  if (allErrors.length > 0) {
    console.error('VERIFY_PR_EVIDENCE: FAILED');
    for (const err of allErrors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log('VERIFY_PR_EVIDENCE: PASSED');
  process.exit(0);
}
