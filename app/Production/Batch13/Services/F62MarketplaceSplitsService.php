<?php

declare(strict_types=1);

namespace App\Production\Batch13\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch13\Repositories\F62MarketplaceSplitsRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F62: Marketplace Split-Payments & Payout Ledger — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Penny-exact multi-party split validation (sum(share_bps) === 10000 -> else 400 INVALID_SPLIT_BPS_TOTAL)
 *  - Deterministic integer-cent allocation with remainder distribution, 1099/TDS withholding, and chargeback clawback
 *  - Payout ledger SHA-256 integrity digest
 *  - [SES-2] deterministic fallback when tenant degrades: records splits in degraded_payout_hold without releasing disbursements
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F62MarketplaceSplitsService
{
    public const EVENT_TYPE = 'com.meridian.r20.marketplace_split_payments_payout_ledger.v1';
    public const SOURCE = '/api/v2/invoise_rj/marketplace-splits';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const SLA_TARGET_MS = 120_000;
    /** @var list<string> */
    private const VALID_TAX_REGIMES = ['1099', 'TDS', 'EXEMPT'];

    public function __construct(
        private readonly F62MarketplaceSplitsRepository $repository,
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
        $computed = $this->computeMarketplaceSplits($validated, $principal->tenantId, $degraded, $startedAt);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f62_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['flow_status'],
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
                'payment_id' => $validated['payment_id'],
                'gross_amount_cents' => $validated['gross_amount_cents'],
                'total_net_payout_cents' => $computed['total_net_payout_cents'],
                'penny_exact_verified' => $computed['penny_exact_verified'],
                'degraded_fallback_used' => $degraded,
                'payout_ledger_sha256' => $computed['payout_ledger_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Marketplace split record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Marketplace split record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeMarketplaceSplits($validated, $principal->tenantId, $degraded, $startedAt);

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
            status: (string) $computed['flow_status'],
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
                'degraded_fallback_used' => $degraded,
                'payout_ledger_sha256' => $computed['payout_ledger_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Marketplace split record not found.', retryable: false);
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
     *   payment_id: string,
     *   currency: string,
     *   gross_amount_cents: int,
     *   splits: list<array{
     *     party_id: string,
     *     share_bps: int,
     *     tax_regime: string,
     *     withholding_bps: int,
     *     prior_clawback_cents: int
     *   }>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $paymentId = trim((string) ($payload['payment_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $grossAmountCents = isset($payload['gross_amount_cents']) && is_numeric($payload['gross_amount_cents'])
            ? (int) $payload['gross_amount_cents']
            : 0;

        if ($paymentId === '' || ! preg_match('/^[A-Z]{3}$/', $currency) || $grossAmountCents <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_SPLIT_PAYLOAD',
                'payment_id, 3-letter ISO currency, and gross_amount_cents > 0 are required.',
                retryable: false,
            );
        }

        $rawSplits = $payload['splits'] ?? null;
        if (! is_array($rawSplits) || $rawSplits === []) {
            throw new ProdFeatureException(400, 'MISSING_SPLITS', 'splits must be a non-empty list.', retryable: false);
        }

        $splits = [];
        $totalShareBps = 0;

        foreach ($rawSplits as $raw) {
            if (! is_array($raw)) {
                throw new ProdFeatureException(400, 'INVALID_SPLIT_ENTRY', 'Each split entry must be an object.', retryable: false);
            }

            $partyId = trim((string) ($raw['party_id'] ?? ''));
            $shareBps = isset($raw['share_bps']) && is_numeric($raw['share_bps']) ? (int) $raw['share_bps'] : 0;
            $taxRegime = strtoupper(trim((string) ($raw['tax_regime'] ?? '')));
            $withholdingBps = isset($raw['withholding_bps']) && is_numeric($raw['withholding_bps']) ? (int) $raw['withholding_bps'] : -1;
            $priorClawbackCents = isset($raw['prior_clawback_cents']) && is_numeric($raw['prior_clawback_cents']) ? (int) $raw['prior_clawback_cents'] : -1;

            if ($partyId === '' || $shareBps <= 0) {
                throw new ProdFeatureException(400, 'INVALID_SPLIT_ENTRY', 'Each split requires party_id and share_bps > 0.', retryable: false);
            }
            if (! in_array($taxRegime, self::VALID_TAX_REGIMES, true)) {
                throw new ProdFeatureException(400, 'INVALID_TAX_REGIME', 'tax_regime must be one of 1099, TDS, or EXEMPT.', retryable: false);
            }
            if ($withholdingBps < 0 || $withholdingBps > 5000) {
                throw new ProdFeatureException(400, 'INVALID_WITHHOLDING_BPS', 'withholding_bps must be between 0 and 5000.', retryable: false);
            }
            if ($priorClawbackCents < 0) {
                throw new ProdFeatureException(400, 'INVALID_CLAWBACK_AMOUNT', 'prior_clawback_cents must be >= 0.', retryable: false);
            }

            $totalShareBps += $shareBps;
            $splits[] = [
                'party_id' => $partyId,
                'share_bps' => $shareBps,
                'tax_regime' => $taxRegime,
                'withholding_bps' => $withholdingBps,
                'prior_clawback_cents' => $priorClawbackCents,
            ];
        }

        if ($totalShareBps !== 10000) {
            throw new ProdFeatureException(
                400,
                'INVALID_SPLIT_BPS_TOTAL',
                'Sum of split share_bps must equal exactly 10000; got ' . $totalShareBps . '.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'payment_id' => $paymentId,
            'currency' => $currency,
            'gross_amount_cents' => $grossAmountCents,
            'splits' => $splits,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   payment_id: string,
     *   currency: string,
     *   gross_amount_cents: int,
     *   splits: list<array{
     *     party_id: string,
     *     share_bps: int,
     *     tax_regime: string,
     *     withholding_bps: int,
     *     prior_clawback_cents: int
     *   }>
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeMarketplaceSplits(
        array $validated,
        string $tenantId,
        bool $degraded,
        int $startedAt,
    ): array {
        $grossAmountCents = $validated['gross_amount_cents'];
        $allocations = [];
        $allocatedSum = 0;

        foreach ($validated['splits'] as $split) {
            $baseAllocation = intdiv($grossAmountCents * $split['share_bps'], 10000);
            $allocations[] = $baseAllocation;
            $allocatedSum += $baseAllocation;
        }

        $remainderCents = $grossAmountCents - $allocatedSum;
        $partyCount = count($validated['splits']);
        for ($i = 0; $i < $remainderCents; $i++) {
            $allocations[$i % $partyCount] += 1;
        }

        $finalAllocatedSum = 0;
        $totalTaxWithheldCents = 0;
        $totalClawbackAppliedCents = 0;
        $totalNetPayoutCents = 0;
        $totalRemainingClawbackCents = 0;
        $partyLedgers = [];

        foreach ($validated['splits'] as $index => $split) {
            $allocated = $allocations[$index];
            $taxWithheld = intdiv($allocated * $split['withholding_bps'] + 5000, 10000);
            $afterTax = $allocated - $taxWithheld;
            $clawbackApplied = min($afterTax, $split['prior_clawback_cents']);
            $netPayout = $afterTax - $clawbackApplied;
            $remainingClawback = $split['prior_clawback_cents'] - $clawbackApplied;

            $finalAllocatedSum += $allocated;
            $totalTaxWithheldCents += $taxWithheld;
            $totalClawbackAppliedCents += $clawbackApplied;
            $totalNetPayoutCents += $netPayout;
            $totalRemainingClawbackCents += $remainingClawback;

            $partyLedgers[] = [
                'party_id' => $split['party_id'],
                'share_bps' => $split['share_bps'],
                'tax_regime' => $split['tax_regime'],
                'withholding_bps' => $split['withholding_bps'],
                'allocated_cents' => $allocated,
                'tax_withheld_cents' => $taxWithheld,
                'after_tax_cents' => $afterTax,
                'prior_clawback_cents' => $split['prior_clawback_cents'],
                'clawback_applied_cents' => $clawbackApplied,
                'net_payout_cents' => $netPayout,
                'remaining_clawback_cents' => $remainingClawback,
            ];
        }

        $pennyExactVerified = $finalAllocatedSum === $grossAmountCents;
        $payoutLedgerSha256 = hash(
            'sha256',
            $tenantId . '|' . $validated['payment_id'] . '|' . $validated['currency'] . '|' . $grossAmountCents . '|' . json_encode($partyLedgers, JSON_THROW_ON_ERROR),
        );
        $elapsedMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return [
            'contract_version' => $validated['contract_version'],
            'flow_status' => $degraded ? 'degraded_payout_hold' : 'payout_ledger_settled',
            'degraded_fallback_used' => $degraded,
            'disbursements_released' => ! $degraded,
            'payment_id' => $validated['payment_id'],
            'currency' => $validated['currency'],
            'gross_amount_cents' => $grossAmountCents,
            'remainder_cents_distributed' => $remainderCents,
            'penny_exact_verified' => $pennyExactVerified,
            'total_allocated_cents' => $finalAllocatedSum,
            'total_tax_withheld_cents' => $totalTaxWithheldCents,
            'total_clawback_applied_cents' => $totalClawbackAppliedCents,
            'total_net_payout_cents' => $totalNetPayoutCents,
            'total_remaining_clawback_cents' => $totalRemainingClawbackCents,
            'payout_ledger_sha256' => $payoutLedgerSha256,
            'allocations' => $partyLedgers,
            'sla' => [
                'target_ms' => self::SLA_TARGET_MS,
                'measured_ms' => $elapsedMs,
                'sla_met' => $elapsedMs <= self::SLA_TARGET_MS,
            ],
        ];
    }
}
