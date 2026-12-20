<?php

declare(strict_types=1);

namespace App\Production\Batch10\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Repositories\F47HybridPricingDslRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F47: Hybrid Seat+Usage+Min-Commit Pricing DSL — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Declarative versioned rate-card validator (strictly increasing tier bounds, <= 1 unbounded final tier)
 *  - Exact integer-cent hybrid rating (seat subtotal + graduated tier usage + min-commit true-up, zero rounding drift)
 *  - Deterministic rate-card SHA-256 digest
 *  - [SES-2] deterministic flat-tier fallback when tenant control-plane degrades
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F47HybridPricingDslService
{
    public const EVENT_TYPE = 'com.meridian.r20.hybrid_seat_usage_min_commit_pricing_dsl.v1';
    public const SOURCE = '/api/v2/invoise_rj/hybrid-pricing-dsl';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/hybrid-seat-usage-min-commit-pricing-dsl';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F47HybridPricingDslRepository $repository,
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
        $computed = $this->rateHybridPlan($validated, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f47_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_flat_estimate' : 'rated',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['tiers'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'plan_id' => $validated['plan_id'],
                'rate_card_version' => $validated['rate_card_version'],
                'gross_total_cents' => $computed['gross_total_cents'],
                'commit_true_up_cents' => $computed['commit_true_up_cents'],
                'rate_card_sha256' => $computed['rate_card_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Hybrid pricing evaluation record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Hybrid pricing evaluation record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->rateHybridPlan($validated, $degraded);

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
            status: $degraded ? 'degraded_flat_estimate' : 'rated',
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
                'gross_total_cents' => $computed['gross_total_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Hybrid pricing evaluation record not found.', retryable: false);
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
     *   plan_id: string,
     *   rate_card_version: string,
     *   currency: string,
     *   seats: int,
     *   seat_unit_price_cents: int,
     *   usage_units: int,
     *   min_commit_cents: int,
     *   tiers: list<array{up_to: int|null, unit_price_cents: int}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $planId = trim((string) ($payload['plan_id'] ?? ''));
        if (! preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/', $planId)) {
            throw new ProdFeatureException(400, 'INVALID_PLAN_ID', 'plan_id must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$.', retryable: false);
        }

        $rateCardVersion = trim((string) ($payload['rate_card_version'] ?? ''));
        if (! preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$/', $rateCardVersion)) {
            throw new ProdFeatureException(400, 'INVALID_RATE_CARD_VERSION', 'rate_card_version must be a non-empty version identifier.', retryable: false);
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO 4217 code.', retryable: false);
        }

        $seats = $this->parseNonNegativeInt($payload, 'seats', 'INVALID_SEATS');
        $seatUnitPriceCents = $this->parseNonNegativeInt($payload, 'seat_unit_price_cents', 'INVALID_SEAT_UNIT_PRICE');
        $usageUnits = $this->parseNonNegativeInt($payload, 'usage_units', 'INVALID_USAGE_UNITS');
        $minCommitCents = $this->parseNonNegativeInt($payload, 'min_commit_cents', 'INVALID_MIN_COMMIT');

        $rawTiers = $payload['tiers'] ?? null;
        if (! is_array($rawTiers) || $rawTiers === []) {
            throw new ProdFeatureException(400, 'INVALID_TIER_BOUNDS', 'tiers must be a non-empty array of tier definitions.', retryable: false);
        }

        /** @var list<array{up_to: int|null, unit_price_cents: int}> $tiers */
        $tiers = [];
        $prevUpTo = null;
        $seenUnbounded = false;

        foreach (array_values($rawTiers) as $idx => $rawTier) {
            if (! is_array($rawTier)) {
                throw new ProdFeatureException(400, 'INVALID_TIER_BOUNDS', "Tier at index {$idx} must be an object.", retryable: false);
            }

            if ($seenUnbounded) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TIER_BOUNDS',
                    'Unbounded (null) tier must be the final tier with no subsequent tiers.',
                    retryable: false,
                );
            }

            $upToRaw = $rawTier['up_to'] ?? null;
            $upTo = null;
            if ($upToRaw !== null) {
                if (is_int($upToRaw)) {
                    $upTo = $upToRaw;
                } elseif (is_string($upToRaw) && ctype_digit(trim($upToRaw))) {
                    $upTo = (int) trim($upToRaw);
                } else {
                    throw new ProdFeatureException(
                        400,
                        'INVALID_TIER_BOUNDS',
                        "Tier at index {$idx} must have an integer or null up_to bound.",
                        retryable: false,
                    );
                }

                if ($upTo <= 0 || ($prevUpTo !== null && $upTo <= $prevUpTo)) {
                    throw new ProdFeatureException(
                        400,
                        'INVALID_TIER_BOUNDS',
                        'Tier up_to bounds must be strictly increasing positive integers.',
                        retryable: false,
                    );
                }

                $prevUpTo = $upTo;
            } else {
                $seenUnbounded = true;
            }

            $unitPriceRaw = $rawTier['unit_price_cents'] ?? null;
            $unitPriceCents = null;
            if (is_int($unitPriceRaw)) {
                $unitPriceCents = $unitPriceRaw;
            } elseif (is_string($unitPriceRaw) && ctype_digit(trim($unitPriceRaw))) {
                $unitPriceCents = (int) trim($unitPriceRaw);
            }
            if ($unitPriceCents === null || $unitPriceCents < 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TIER_PRICE',
                    "Tier at index {$idx} requires non-negative integer unit_price_cents.",
                    retryable: false,
                );
            }

            $tiers[] = [
                'up_to' => $upTo,
                'unit_price_cents' => $unitPriceCents,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'plan_id' => $planId,
            'rate_card_version' => $rateCardVersion,
            'currency' => $currency,
            'seats' => $seats,
            'seat_unit_price_cents' => $seatUnitPriceCents,
            'usage_units' => $usageUnits,
            'min_commit_cents' => $minCommitCents,
            'tiers' => $tiers,
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function parseNonNegativeInt(array $payload, string $field, string $errorCode): int
    {
        $raw = $payload[$field] ?? null;
        if (is_int($raw) && $raw >= 0) {
            return $raw;
        }
        if (is_string($raw) && ctype_digit(trim($raw))) {
            return (int) trim($raw);
        }

        throw new ProdFeatureException(
            400,
            $errorCode,
            "{$field} must be a non-negative integer.",
            retryable: false,
        );
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   plan_id: string,
     *   rate_card_version: string,
     *   currency: string,
     *   seats: int,
     *   seat_unit_price_cents: int,
     *   usage_units: int,
     *   min_commit_cents: int,
     *   tiers: list<array{up_to: int|null, unit_price_cents: int}>
     * }  $validated
     * @return array<string, mixed>
     */
    private function rateHybridPlan(array $validated, bool $degraded): array
    {
        $seatSubtotalCents = $validated['seats'] * $validated['seat_unit_price_cents'];
        $usageUnits = $validated['usage_units'];
        $tiers = $validated['tiers'];

        $tierBreakdown = [];
        $usageSubtotalCents = 0;

        if ($degraded) {
            // [SES-2] Deterministic flat-tier fallback: avoid evaluating graduated overage tiers.
            $flatUnitPriceCents = $tiers[0]['unit_price_cents'];
            $usageSubtotalCents = $usageUnits * $flatUnitPriceCents;
        } else {
            $lowerBound = 0;
            $remaining = $usageUnits;

            foreach ($tiers as $index => $tier) {
                $upTo = $tier['up_to'];
                $unitPriceCents = $tier['unit_price_cents'];
                $capacity = $upTo === null ? $remaining : max(0, $upTo - $lowerBound);
                $unitsInTier = min($remaining, $capacity);
                $subtotalCents = $unitsInTier * $unitPriceCents;

                $usageSubtotalCents += $subtotalCents;
                $remaining -= $unitsInTier;

                $tierBreakdown[] = [
                    'tier_index' => $index,
                    'from_unit' => $lowerBound,
                    'up_to' => $upTo,
                    'unit_price_cents' => $unitPriceCents,
                    'units_billed' => $unitsInTier,
                    'subtotal_cents' => $subtotalCents,
                ];

                if ($upTo !== null) {
                    $lowerBound = $upTo;
                }
            }
        }

        $rawSubtotalCents = $seatSubtotalCents + $usageSubtotalCents;
        $grossTotalCents = max($rawSubtotalCents, $validated['min_commit_cents']);
        $commitTrueUpCents = max(0, $validated['min_commit_cents'] - $rawSubtotalCents);

        $rateCardSha256 = hash('sha256', (string) json_encode([
            'plan_id' => $validated['plan_id'],
            'rate_card_version' => $validated['rate_card_version'],
            'currency' => $validated['currency'],
            'seat_unit_price_cents' => $validated['seat_unit_price_cents'],
            'min_commit_cents' => $validated['min_commit_cents'],
            'tiers' => $tiers,
        ], JSON_UNESCAPED_SLASHES));

        return [
            'contract_version' => $validated['contract_version'],
            'plan_id' => $validated['plan_id'],
            'rate_card_version' => $validated['rate_card_version'],
            'currency' => $validated['currency'],
            'seats' => $validated['seats'],
            'usage_units' => $usageUnits,
            'seat_subtotal_cents' => $seatSubtotalCents,
            'usage_subtotal_cents' => $usageSubtotalCents,
            'raw_subtotal_cents' => $rawSubtotalCents,
            'min_commit_cents' => $validated['min_commit_cents'],
            'gross_total_cents' => $grossTotalCents,
            'commit_true_up_cents' => $commitTrueUpCents,
            'graduated_tiers_evaluated' => ! $degraded,
            'flat_tier_price_cents' => $degraded ? $tiers[0]['unit_price_cents'] : null,
            'tier_breakdown' => $tierBreakdown,
            'rate_card_sha256' => $rateCardSha256,
            'zero_rounding_drift' => true,
        ];
    }
}
