<?php

declare(strict_types=1);

namespace App\Production\Batch12\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Repositories\F57DoubleEntrySubledgerRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F57: Double-Entry Sub-Ledger & GL Journal Sync — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Accounting Period Lock & Chart-of-Accounts (CoA) validation
 *  - Strict Double-Entry Trial-Balance Invariant (total_debit_cents === total_credit_cents > 0)
 *  - ERP journal payload emission (netsuite, xero, quickbooks) with journal_sha256
 *  - [SES-2] deterministic fallback when tenant is degraded: persists in degraded_staged_export without live ERP push
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F57DoubleEntrySubledgerService
{
    public const EVENT_TYPE = 'com.meridian.r20.double_entry_sub_ledger_gl_journal_sync.v1';
    public const SOURCE = '/api/v2/invoise_rj/double-entry-subledger';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /**
     * @var list<string>
     */
    private const ALLOWED_ERP_TARGETS = [
        'netsuite',
        'xero',
        'quickbooks',
    ];

    public function __construct(
        private readonly F57DoubleEntrySubledgerRepository $repository,
        private readonly TenantResilienceGuard $resilience,
    ) {
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>, replayed: bool}
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        string $idempotencyKey,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            $secret = TenantResilienceGuard::resolveSigningSecret();
            $event = TenantResilienceGuard::buildCloudEvent(
                self::EVENT_TYPE,
                self::SOURCE,
                $principal->tenantId,
                (string) $existing['id'],
                ['replayed' => true, 'status' => $existing['status']],
                $secret,
            );

            return ['record' => $existing, 'event' => $event, 'replayed' => true];
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeJournalEntry($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f57_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['journal_status'],
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: 1,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'journal_ref' => $validated['journal_ref'],
                'erp_target' => $validated['erp_target'],
                'total_debit_cents' => $computed['total_debit_cents'],
                'total_credit_cents' => $computed['total_credit_cents'],
                'trial_balance_verified' => $computed['trial_balance_verified'],
                'journal_sha256' => $computed['journal_sha256'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $record, 'event' => $event, 'replayed' => false];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        return $this->repository->listByTenant($principal->tenantId, $limit);
    }

    /**
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->repository->findById($principal->tenantId, $id);
        if ($record === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Double-entry sub-ledger journal record not found.', retryable: false);
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>}
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findById($principal->tenantId, $id);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Double-entry sub-ledger journal record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeJournalEntry($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: (string) $computed['journal_status'],
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            [
                'status' => $updated['status'],
                'version' => $updated['version'],
                'journal_sha256' => $computed['journal_sha256'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Double-entry sub-ledger journal record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   journal_ref: string,
     *   accounting_period: string,
     *   period_locked: bool,
     *   erp_target: string,
     *   currency: string,
     *   allowed_coa_codes: list<string>,
     *   lines: list<array{account_code: string, debit_cents: int, credit_cents: int, memo: string}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $journalRef = trim((string) ($payload['journal_ref'] ?? ''));
        $accountingPeriod = trim((string) ($payload['accounting_period'] ?? ''));
        $periodLocked = (bool) ($payload['period_locked'] ?? false);
        $erpTarget = strtolower(trim((string) ($payload['erp_target'] ?? '')));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));

        if ($journalRef === '' || ! preg_match('/^\d{4}-(0[1-9]|1[0-2])$/', $accountingPeriod)) {
            throw new ProdFeatureException(
                400,
                'INVALID_JOURNAL_PAYLOAD',
                'journal_ref and accounting_period (YYYY-MM) are required.',
                retryable: false,
            );
        }

        if ($periodLocked) {
            throw new ProdFeatureException(
                400,
                'ACCOUNTING_PERIOD_LOCKED',
                'Accounting period ' . $accountingPeriod . ' is locked; journal entries cannot be posted.',
                retryable: false,
            );
        }

        if (! in_array($erpTarget, self::ALLOWED_ERP_TARGETS, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_ERP_TARGET',
                'erp_target must be one of: netsuite, xero, quickbooks.',
                retryable: false,
            );
        }

        if (! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(
                400,
                'INVALID_CURRENCY',
                'currency must be a 3-letter ISO code.',
                retryable: false,
            );
        }

        $rawCoa = $payload['allowed_coa_codes'] ?? null;
        if (! is_array($rawCoa) || count($rawCoa) === 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_COA_CODES',
                'allowed_coa_codes must be a non-empty list of valid account codes.',
                retryable: false,
            );
        }

        /** @var list<string> $allowedCoaCodes */
        $allowedCoaCodes = [];
        foreach ($rawCoa as $code) {
            if (! is_string($code)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_COA_CODES',
                    'Each entry in allowed_coa_codes must be a non-empty string.',
                    retryable: false,
                );
            }
            $trimmedCode = trim($code);
            if ($trimmedCode === '') {
                throw new ProdFeatureException(
                    400,
                    'INVALID_COA_CODES',
                    'Each entry in allowed_coa_codes must be a non-empty string.',
                    retryable: false,
                );
            }
            if (! in_array($trimmedCode, $allowedCoaCodes, true)) {
                $allowedCoaCodes[] = $trimmedCode;
            }
        }

        $rawLines = $payload['lines'] ?? null;
        if (! is_array($rawLines) || count($rawLines) < 2) {
            throw new ProdFeatureException(
                400,
                'INVALID_JOURNAL_LINE',
                'lines must contain at least 2 journal entries.',
                retryable: false,
            );
        }

        /** @var list<array{account_code: string, debit_cents: int, credit_cents: int, memo: string}> $lines */
        $lines = [];
        foreach ($rawLines as $rawLine) {
            if (! is_array($rawLine)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_JOURNAL_LINE',
                    'Each journal line must be an object containing account_code, debit_cents, credit_cents, and memo.',
                    retryable: false,
                );
            }

            $accountCode = isset($rawLine['account_code']) && is_string($rawLine['account_code'])
                ? trim($rawLine['account_code'])
                : '';
            if ($accountCode === '' || ! in_array($accountCode, $allowedCoaCodes, true)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_COA_ACCOUNT_MAPPING',
                    'Journal line account_code "' . $accountCode . '" is not present in allowed_coa_codes.',
                    retryable: false,
                );
            }

            $debitRaw = $rawLine['debit_cents'] ?? null;
            $creditRaw = $rawLine['credit_cents'] ?? null;
            if (! is_numeric($debitRaw) || ! is_numeric($creditRaw)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_JOURNAL_LINE',
                    'debit_cents and credit_cents must be non-negative integers.',
                    retryable: false,
                );
            }

            $debitCents = (int) $debitRaw;
            $creditCents = (int) $creditRaw;
            if ($debitCents < 0 || $creditCents < 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_JOURNAL_LINE',
                    'debit_cents and credit_cents must be >= 0.',
                    retryable: false,
                );
            }
            if (($debitCents === 0 && $creditCents === 0) || ($debitCents > 0 && $creditCents > 0)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_JOURNAL_LINE',
                    'Each journal line must have strictly one side populated (either debit_cents > 0 or credit_cents > 0).',
                    retryable: false,
                );
            }

            $memo = isset($rawLine['memo']) && is_string($rawLine['memo']) ? trim($rawLine['memo']) : '';
            $lines[] = [
                'account_code' => $accountCode,
                'debit_cents' => $debitCents,
                'credit_cents' => $creditCents,
                'memo' => $memo,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'journal_ref' => $journalRef,
            'accounting_period' => $accountingPeriod,
            'period_locked' => false,
            'erp_target' => $erpTarget,
            'currency' => $currency,
            'allowed_coa_codes' => $allowedCoaCodes,
            'lines' => $lines,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   journal_ref: string,
     *   accounting_period: string,
     *   period_locked: bool,
     *   erp_target: string,
     *   currency: string,
     *   allowed_coa_codes: list<string>,
     *   lines: list<array{account_code: string, debit_cents: int, credit_cents: int, memo: string}>
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeJournalEntry(array $validated, string $tenantId, bool $degraded): array
    {
        $totalDebitCents = 0;
        $totalCreditCents = 0;
        foreach ($validated['lines'] as $line) {
            $totalDebitCents += $line['debit_cents'];
            $totalCreditCents += $line['credit_cents'];
        }

        if ($totalDebitCents !== $totalCreditCents || $totalDebitCents <= 0) {
            throw new ProdFeatureException(
                400,
                'UNBALANCED_JOURNAL_ENTRY',
                'Trial-balance invariant violated: total_debit_cents (' . $totalDebitCents . ') must equal total_credit_cents (' . $totalCreditCents . ') and be > 0.',
                retryable: false,
            );
        }

        $erpJournalPayload = [
            'target' => $validated['erp_target'],
            'journal_ref' => $validated['journal_ref'],
            'accounting_period' => $validated['accounting_period'],
            'currency' => $validated['currency'],
            'total_debit_cents' => $totalDebitCents,
            'total_credit_cents' => $totalCreditCents,
            'line_count' => count($validated['lines']),
            'lines' => $validated['lines'],
        ];

        $journalSha256 = hash(
            'sha256',
            $tenantId
                . '|' . $validated['journal_ref']
                . '|' . $validated['accounting_period']
                . '|' . $validated['erp_target']
                . '|' . $validated['currency']
                . '|' . $totalDebitCents
                . '|' . $totalCreditCents
                . '|' . (string) json_encode($validated['lines']),
        );

        return [
            'contract_version' => $validated['contract_version'],
            'journal_status' => $degraded ? 'degraded_staged_export' : 'synced',
            'journal_ref' => $validated['journal_ref'],
            'accounting_period' => $validated['accounting_period'],
            'erp_target' => $validated['erp_target'],
            'currency' => $validated['currency'],
            'total_debit_cents' => $totalDebitCents,
            'total_credit_cents' => $totalCreditCents,
            'trial_balance_verified' => true,
            'line_count' => count($validated['lines']),
            'live_erp_push' => ! $degraded,
            'erp_journal_payload' => $erpJournalPayload,
            'journal_sha256' => $journalSha256,
        ];
    }
}
