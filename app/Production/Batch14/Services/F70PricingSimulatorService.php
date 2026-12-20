<?php

declare(strict_types=1);

namespace App\Production\Batch14\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch14\Repositories\F70PricingSimulatorRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F70: Historical Usage Pricing-Model Simulator — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Read-only sandbox simulation validation (simulation_id, 3-letter ISO currency, positive unit prices,
 *    elasticity_band_bps in 0..5000, non-empty customers list with usage_units_90d >= 0)
 *  - Exact integer-cent customer-level revenue diff and elastic sensitivity band
 *  - [SES-2] deterministic fallback when tenant degrades: aggregate totals without per-customer diff breakdown
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F70PricingSimulatorService
{
    public const EVENT_TYPE = 'com.meridian.r20.historical_usage_pricing_model_simulator.v1';
    public const SOURCE = '/api/v2/invoise_rj/historical-usage-pricing-model-simulator';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F70PricingSimulatorRepository $repository,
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
        $computed = $this->computeSimulation($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f70_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['status'],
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
                'simulation_id' => $validated['simulation_id'],
                'total_current_revenue_cents' => $computed['total_current_revenue_cents'],
                'total_draft_revenue_cents' => $computed['total_draft_revenue_cents'],
                'total_delta_cents' => $computed['total_delta_cents'],
                'sandbox_read_only' => true,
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Pricing simulation record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Pricing simulation record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeSimulation($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['status'],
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
                'sandbox_read_only' => true,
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Pricing simulation record not found.', retryable: false);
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
     *   simulation_id: string,
     *   currency: string,
     *   current_unit_price_cents: int,
     *   draft_unit_price_cents: int,
     *   elasticity_band_bps: int,
     *   customers: list<array{customer_id: string, usage_units_90d: int}>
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

        $simulationId = trim((string) ($payload['simulation_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $currentUnitPriceCents = isset($payload['current_unit_price_cents']) && is_numeric($payload['current_unit_price_cents'])
            ? (int) $payload['current_unit_price_cents']
            : 0;
        $draftUnitPriceCents = isset($payload['draft_unit_price_cents']) && is_numeric($payload['draft_unit_price_cents'])
            ? (int) $payload['draft_unit_price_cents']
            : 0;

        if (! isset($payload['elasticity_band_bps']) || ! is_numeric($payload['elasticity_band_bps'])) {
            throw new ProdFeatureException(
                400,
                'INVALID_SIMULATION_INPUT',
                'elasticity_band_bps must be an integer between 0 and 5000.',
                retryable: false,
            );
        }
        $elasticityBandBps = (int) $payload['elasticity_band_bps'];

        if (
            $simulationId === ''
            || ! preg_match('/^[A-Z]{3}$/', $currency)
            || $currentUnitPriceCents <= 0
            || $draftUnitPriceCents <= 0
            || $elasticityBandBps < 0
            || $elasticityBandBps > 5000
        ) {
            throw new ProdFeatureException(
                400,
                'INVALID_SIMULATION_INPUT',
                'simulation_id, 3-letter ISO currency, current_unit_price_cents > 0, draft_unit_price_cents > 0, and elasticity_band_bps (0..5000) are required.',
                retryable: false,
            );
        }

        $rawCustomers = $payload['customers'] ?? null;
        if (! is_array($rawCustomers) || $rawCustomers === []) {
            throw new ProdFeatureException(
                400,
                'INVALID_SIMULATION_INPUT',
                'A non-empty customers list is required for pricing simulation.',
                retryable: false,
            );
        }

        $customers = [];
        foreach ($rawCustomers as $rawCustomer) {
            if (! is_array($rawCustomer)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_SIMULATION_INPUT',
                    'Each customer entry must be an object with customer_id and usage_units_90d.',
                    retryable: false,
                );
            }
            $customerId = trim((string) ($rawCustomer['customer_id'] ?? ''));
            if (! isset($rawCustomer['usage_units_90d']) || ! is_numeric($rawCustomer['usage_units_90d'])) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_SIMULATION_INPUT',
                    'Each customer entry requires numeric usage_units_90d >= 0.',
                    retryable: false,
                );
            }
            $usageUnits = (int) $rawCustomer['usage_units_90d'];
            if ($customerId === '' || $usageUnits < 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_SIMULATION_INPUT',
                    'Each customer entry requires non-empty customer_id and usage_units_90d >= 0.',
                    retryable: false,
                );
            }
            $customers[] = [
                'customer_id' => $customerId,
                'usage_units_90d' => $usageUnits,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'simulation_id' => $simulationId,
            'currency' => $currency,
            'current_unit_price_cents' => $currentUnitPriceCents,
            'draft_unit_price_cents' => $draftUnitPriceCents,
            'elasticity_band_bps' => $elasticityBandBps,
            'customers' => $customers,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   simulation_id: string,
     *   currency: string,
     *   current_unit_price_cents: int,
     *   draft_unit_price_cents: int,
     *   elasticity_band_bps: int,
     *   customers: list<array{customer_id: string, usage_units_90d: int}>
     * }  $validated
     * @return array{
     *   contract_version: string,
     *   simulation_id: string,
     *   currency: string,
     *   status: string,
     *   sandbox_read_only: bool,
     *   degraded_fallback_used: bool,
     *   customer_count: int,
     *   customer_diffs: list<array{
     *     customer_id: string,
     *     usage_units_90d: int,
     *     current_revenue_cents: int,
     *     draft_revenue_cents: int,
     *     delta_cents: int,
     *     delta_bps: int
     *   }>,
     *   total_current_revenue_cents: int,
     *   total_draft_revenue_cents: int,
     *   total_delta_cents: int,
     *   elasticity_band_bps: int,
     *   elastic_low_revenue_cents: int,
     *   elastic_high_revenue_cents: int,
     *   simulation_sha256: string
     * }
     */
    private function computeSimulation(array $validated, string $tenantId, bool $degraded): array
    {
        $currentPrice = $validated['current_unit_price_cents'];
        $draftPrice = $validated['draft_unit_price_cents'];
        $elasticityBandBps = $validated['elasticity_band_bps'];

        $totalCurrent = 0;
        $totalDraft = 0;
        $customerDiffs = [];

        foreach ($validated['customers'] as $customer) {
            $units = $customer['usage_units_90d'];
            $currentRevenue = $units * $currentPrice;
            $draftRevenue = $units * $draftPrice;
            $delta = $draftRevenue - $currentRevenue;
            $deltaBps = $currentRevenue > 0 ? intdiv($delta * 10000, $currentRevenue) : 0;

            $totalCurrent += $currentRevenue;
            $totalDraft += $draftRevenue;

            if (! $degraded) {
                $customerDiffs[] = [
                    'customer_id' => $customer['customer_id'],
                    'usage_units_90d' => $units,
                    'current_revenue_cents' => $currentRevenue,
                    'draft_revenue_cents' => $draftRevenue,
                    'delta_cents' => $delta,
                    'delta_bps' => $deltaBps,
                ];
            }
        }

        $totalDelta = $totalDraft - $totalCurrent;
        $elasticLow = intdiv($totalDraft * (10000 - $elasticityBandBps), 10000);
        $elasticHigh = intdiv($totalDraft * (10000 + $elasticityBandBps), 10000);

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'simulation_id' => $validated['simulation_id'],
                'currency' => $validated['currency'],
                'status' => 'degraded_aggregate_only',
                'sandbox_read_only' => true,
                'degraded_fallback_used' => true,
                'customer_count' => count($validated['customers']),
                'customer_diffs' => [],
                'total_current_revenue_cents' => $totalCurrent,
                'total_draft_revenue_cents' => $totalDraft,
                'total_delta_cents' => $totalDelta,
                'elasticity_band_bps' => $elasticityBandBps,
                'elastic_low_revenue_cents' => $elasticLow,
                'elastic_high_revenue_cents' => $elasticHigh,
                'simulation_sha256' => hash(
                    'sha256',
                    $tenantId . '|' . $validated['simulation_id'] . '|degraded|' . $totalCurrent . '|' . $totalDraft . '|' . $elasticLow . '|' . $elasticHigh,
                ),
            ];
        }

        return [
            'contract_version' => $validated['contract_version'],
            'simulation_id' => $validated['simulation_id'],
            'currency' => $validated['currency'],
            'status' => 'simulation_completed',
            'sandbox_read_only' => true,
            'degraded_fallback_used' => false,
            'customer_count' => count($customerDiffs),
            'customer_diffs' => $customerDiffs,
            'total_current_revenue_cents' => $totalCurrent,
            'total_draft_revenue_cents' => $totalDraft,
            'total_delta_cents' => $totalDelta,
            'elasticity_band_bps' => $elasticityBandBps,
            'elastic_low_revenue_cents' => $elasticLow,
            'elastic_high_revenue_cents' => $elasticHigh,
            'simulation_sha256' => hash(
                'sha256',
                $tenantId . '|' . $validated['simulation_id'] . '|' . $validated['currency'] . '|' . $totalCurrent . '|' . $totalDraft . '|' . $elasticLow . '|' . $elasticHigh,
            ),
        ];
    }
}
