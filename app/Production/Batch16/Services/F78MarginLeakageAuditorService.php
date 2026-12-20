<?php

declare(strict_types=1);

namespace App\Production\Batch16\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Repositories\F78MarginLeakageAuditorRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F78: Autonomous Margin-Leakage & Unbilled Auditor — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Nightly R07 Usage vs R20 Invoice Diff & Benign Free-Tier Policy Filter
 *  - Per-entry leakage calculation with finance-only report flag & SHA-256 checksum
 *  - [SES-2] deterministic fallback when tenant degrades: summary totals without per-account line breakdown
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F78MarginLeakageAuditorService
{
    public const EVENT_TYPE = 'com.meridian.r20.autonomous_margin_leakage_unbilled_auditor.v1';
    public const SOURCE = '/api/v2/invoise_rj/margin-leakage-auditor';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F78MarginLeakageAuditorRepository $repository,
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
        $computed = $this->runAudit($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f78_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['audit_status'],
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
                'audit_run_id' => $validated['audit_run_id'],
                'total_leakage_cents' => $computed['total_leakage_cents'],
                'flagged_accounts_count' => $computed['flagged_accounts_count'],
                'filtered_free_tier_count' => $computed['filtered_free_tier_count'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Margin-leakage audit record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Margin-leakage audit record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->runAudit($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['audit_status'],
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
                'total_leakage_cents' => $computed['total_leakage_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Margin-leakage audit record not found.', retryable: false);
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
     *   audit_run_id: string,
     *   currency: string,
     *   entries: array<int, array{
     *     account_id: string,
     *     metric_key: string,
     *     metered_units: int,
     *     invoiced_units: int,
     *     unit_price_cents: int,
     *     free_tier_units: int,
     *     is_benign_free_tier: bool
     *   }>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $auditRunId = trim((string) ($payload['audit_run_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $rawEntries = $payload['entries'] ?? null;

        if ($auditRunId === '' || ! preg_match('/^[A-Z]{3}$/', $currency) || ! is_array($rawEntries) || $rawEntries === []) {
            throw new ProdFeatureException(
                400,
                'INVALID_AUDIT_INPUT',
                'audit_run_id, 3-letter ISO currency, and a non-empty entries array are required.',
                retryable: false,
            );
        }

        $entries = [];
        foreach (array_values($rawEntries) as $index => $rawEntry) {
            if (! is_array($rawEntry)) {
                throw new ProdFeatureException(400, 'INVALID_AUDIT_ENTRY', "Entry at index {$index} must be an object.", retryable: false);
            }

            $accountId = trim((string) ($rawEntry['account_id'] ?? ''));
            $metricKey = trim((string) ($rawEntry['metric_key'] ?? ''));
            $meteredRaw = $rawEntry['metered_units'] ?? null;
            $invoicedRaw = $rawEntry['invoiced_units'] ?? null;
            $unitPriceRaw = $rawEntry['unit_price_cents'] ?? null;
            $freeTierRaw = $rawEntry['free_tier_units'] ?? null;
            $benignRaw = $rawEntry['is_benign_free_tier'] ?? null;

            if (
                $accountId === ''
                || $metricKey === ''
                || ! is_numeric($meteredRaw)
                || ! is_numeric($invoicedRaw)
                || ! is_numeric($unitPriceRaw)
                || ! is_numeric($freeTierRaw)
                || ! is_bool($benignRaw)
            ) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_AUDIT_ENTRY',
                    "Entry at index {$index} requires account_id, metric_key, numeric metered_units/invoiced_units/unit_price_cents/free_tier_units, and boolean is_benign_free_tier.",
                    retryable: false,
                );
            }

            $meteredUnits = (int) $meteredRaw;
            $invoicedUnits = (int) $invoicedRaw;
            $unitPriceCents = (int) $unitPriceRaw;
            $freeTierUnits = (int) $freeTierRaw;

            if ($meteredUnits < 0 || $invoicedUnits < 0 || $unitPriceCents < 0 || $freeTierUnits < 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_AUDIT_ENTRY',
                    "Entry at index {$index} must have non-negative integer unit and price fields.",
                    retryable: false,
                );
            }

            $entries[] = [
                'account_id' => $accountId,
                'metric_key' => $metricKey,
                'metered_units' => $meteredUnits,
                'invoiced_units' => $invoicedUnits,
                'unit_price_cents' => $unitPriceCents,
                'free_tier_units' => $freeTierUnits,
                'is_benign_free_tier' => $benignRaw,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'audit_run_id' => $auditRunId,
            'currency' => $currency,
            'entries' => $entries,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   audit_run_id: string,
     *   currency: string,
     *   entries: array<int, array{
     *     account_id: string,
     *     metric_key: string,
     *     metered_units: int,
     *     invoiced_units: int,
     *     unit_price_cents: int,
     *     free_tier_units: int,
     *     is_benign_free_tier: bool
     *   }>
     * }  $validated
     * @return array<string, mixed>
     */
    private function runAudit(array $validated, string $tenantId, bool $degraded): array
    {
        $totalLeakageCents = 0;
        $filteredFreeTierCount = 0;
        /** @var array<string, bool> $flaggedAccounts */
        $flaggedAccounts = [];
        /** @var array<int, array<string, mixed>> $lineBreakdown */
        $lineBreakdown = [];

        foreach ($validated['entries'] as $entry) {
            if ($entry['is_benign_free_tier']) {
                $filteredFreeTierCount++;
                $unbilledUnits = 0;
                $leakageCents = 0;
            } else {
                $billableUnits = max(0, $entry['metered_units'] - $entry['free_tier_units']);
                $unbilledUnits = max(0, $billableUnits - $entry['invoiced_units']);
                $leakageCents = $unbilledUnits * $entry['unit_price_cents'];
                if ($leakageCents > 0) {
                    $flaggedAccounts[$entry['account_id']] = true;
                }
            }

            $totalLeakageCents += $leakageCents;
            $lineBreakdown[] = [
                'account_id' => $entry['account_id'],
                'metric_key' => $entry['metric_key'],
                'metered_units' => $entry['metered_units'],
                'invoiced_units' => $entry['invoiced_units'],
                'free_tier_units' => $entry['free_tier_units'],
                'unit_price_cents' => $entry['unit_price_cents'],
                'is_benign_free_tier' => $entry['is_benign_free_tier'],
                'unbilled_units' => $unbilledUnits,
                'leakage_cents' => $leakageCents,
            ];
        }

        $flaggedAccountsCount = count($flaggedAccounts);
        $reportSha256 = hash(
            'sha256',
            $tenantId
                . '|' . $validated['audit_run_id']
                . '|' . $validated['currency']
                . '|' . $totalLeakageCents
                . '|' . $flaggedAccountsCount
                . '|' . $filteredFreeTierCount
                . '|' . ($degraded ? 'degraded_summary' : 'full'),
        );

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'audit_status' => 'degraded_summary_leakage_audit',
                'audit_run_id' => $validated['audit_run_id'],
                'currency' => $validated['currency'],
                'total_leakage_cents' => $totalLeakageCents,
                'flagged_accounts_count' => $flaggedAccountsCount,
                'filtered_free_tier_count' => $filteredFreeTierCount,
                'entries_audited_count' => count($validated['entries']),
                'finance_only' => true,
                'leakage_report_sha256' => $reportSha256,
            ];
        }

        $status = $totalLeakageCents > 0 ? 'margin_leakage_detected' : 'clean_no_leakage';

        return [
            'contract_version' => $validated['contract_version'],
            'audit_status' => $status,
            'audit_run_id' => $validated['audit_run_id'],
            'currency' => $validated['currency'],
            'total_leakage_cents' => $totalLeakageCents,
            'flagged_accounts_count' => $flaggedAccountsCount,
            'filtered_free_tier_count' => $filteredFreeTierCount,
            'entries_audited_count' => count($validated['entries']),
            'finance_only' => true,
            'leakage_report_sha256' => $reportSha256,
            'line_breakdown' => $lineBreakdown,
        ];
    }
}
