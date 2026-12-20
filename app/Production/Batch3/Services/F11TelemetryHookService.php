<?php

declare(strict_types=1);

namespace App\Production\Batch3\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Repositories\F11TelemetryHookRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F11: R07 Telemetry, Error & Usage Metering Hook — Production Execution Kernel.
 *
 * Contract: OWN-14 (contracts.telemetry.otel.v1)
 * Implements:
 *  - Head + tail-based adaptive sampling preserving 100% of error traces, high-latency traces, and cost anomalies
 *  - Deterministic SHA-256 head-sampling for healthy baseline spans (configurable sample_rate_bps 0..10000)
 *  - SLO error-budget burn rate calculation per service window
 *  - [SES-2] deterministic local ring-buffer fallback (still preserves 100% of error spans when OTel collector degrades)
 *  - Live SQL persistence with Idempotency-Key deduplication, optimistic locking (409), & immutable quota ledger
 */
final class F11TelemetryHookService
{
    public const EVENT_TYPE = 'com.meridian.r20.r07_telemetry_error_usage_metering_hook.v1';
    public const SOURCE = '/api/v2/invoise_rj/r07-telemetry-error-usage-metering-hook';
    public const CONTRACT_VERSION = 'contracts.telemetry.otel.v1';

    public function __construct(
        private readonly F11TelemetryHookRepository $repository,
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

        $validated = $this->validatePayload($payload, $principal->tenantId);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->evaluateTelemetryWindow($validated, $principal->tenantId, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f11_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'buffered_degraded' : 'ingested',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['spans'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'service_name' => $validated['service_name'],
                'kept_spans' => $computed['sampling_summary']['kept_count'],
                'error_spans_preserved' => $computed['sampling_summary']['error_preserved_count'],
                'burn_rate' => $computed['slo']['burn_rate'],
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
            throw new ProdFeatureException(404, 'NOT_FOUND', 'Telemetry SLO window record not found.', retryable: false);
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

        $validated = $this->validatePayload($payload, $principal->tenantId);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->evaluateTelemetryWindow($validated, $principal->tenantId, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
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
            status: $degraded ? 'buffered_degraded' : 'ingested',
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
        if (! $this->repository->softDelete($principal->tenantId, $id)) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'Telemetry SLO window record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_units_preserved' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function validatePayload(array $payload, string $tenantId): array
    {
        $contract = isset($payload['contract_version']) && is_string($payload['contract_version'])
            ? trim($payload['contract_version'])
            : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'INVALID_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $serviceName = isset($payload['service_name']) && is_string($payload['service_name']) ? trim($payload['service_name']) : '';
        if ($serviceName === '' || strlen($serviceName) > 64) {
            throw new ProdFeatureException(400, 'INVALID_SERVICE_NAME', 'service_name is required (1..64 chars).', retryable: false);
        }

        $sampleRateBps = isset($payload['sample_rate_bps']) && is_numeric($payload['sample_rate_bps'])
            ? (int) $payload['sample_rate_bps']
            : 1000;
        if ($sampleRateBps < 0 || $sampleRateBps > 10000) {
            throw new ProdFeatureException(400, 'INVALID_SAMPLE_RATE', 'sample_rate_bps must be between 0 and 10000.', retryable: false);
        }

        $latencyThresholdMs = isset($payload['latency_threshold_ms']) && is_numeric($payload['latency_threshold_ms'])
            ? (int) $payload['latency_threshold_ms']
            : 500;
        $costThresholdCents = isset($payload['cost_anomaly_threshold_cents']) && is_numeric($payload['cost_anomaly_threshold_cents'])
            ? (int) $payload['cost_anomaly_threshold_cents']
            : 1000;
        $sloTargetBps = isset($payload['slo_target_bps']) && is_numeric($payload['slo_target_bps'])
            ? (int) $payload['slo_target_bps']
            : 9990;
        if ($sloTargetBps < 9000 || $sloTargetBps >= 10000) {
            throw new ProdFeatureException(400, 'INVALID_SLO_TARGET', 'slo_target_bps must be in 9000..9999.', retryable: false);
        }

        $spans = $payload['spans'] ?? null;
        if (! is_array($spans) || count($spans) === 0 || count($spans) > 500) {
            throw new ProdFeatureException(400, 'INVALID_SPANS', 'spans must contain 1..500 trace entries.', retryable: false);
        }

        $normalizedSpans = [];
        foreach ($spans as $idx => $span) {
            if (! is_array($span)) {
                throw new ProdFeatureException(400, 'INVALID_SPAN', "Span at index {$idx} must be an object.", retryable: false);
            }
            $traceId = isset($span['trace_id']) && is_string($span['trace_id']) ? trim($span['trace_id']) : '';
            $statusCode = isset($span['status_code']) && is_numeric($span['status_code']) ? (int) $span['status_code'] : 200;
            $spanLatency = isset($span['latency_ms']) && is_numeric($span['latency_ms']) ? (int) $span['latency_ms'] : 0;
            $costCents = isset($span['cost_cents']) && is_numeric($span['cost_cents']) ? (int) $span['cost_cents'] : 0;
            $hasError = (bool) ($span['has_error'] ?? ($statusCode >= 500));

            if ($traceId === '' || $spanLatency < 0 || $costCents < 0) {
                throw new ProdFeatureException(400, 'INVALID_SPAN', "Span at index {$idx} requires non-empty trace_id and non-negative latency_ms/cost_cents.", retryable: false);
            }

            $normalizedSpans[] = [
                'trace_id' => $traceId,
                'status_code' => $statusCode,
                'latency_ms' => $spanLatency,
                'cost_cents' => $costCents,
                'has_error' => $hasError,
            ];
        }

        return [
            'tenant_id' => $tenantId,
            'contract_version' => $contract,
            'service_name' => $serviceName,
            'sample_rate_bps' => $sampleRateBps,
            'latency_threshold_ms' => max(1, $latencyThresholdMs),
            'cost_anomaly_threshold_cents' => max(1, $costThresholdCents),
            'slo_target_bps' => $sloTargetBps,
            'spans' => $normalizedSpans,
        ];
    }

    /**
     * Head + tail-based adaptive sampling preserving 100% of error, high-latency, and cost anomaly spans.
     *
     * @param  array<string, mixed>  $validated
     * @return array<string, mixed>
     */
    private function evaluateTelemetryWindow(array $validated, string $tenantId, bool $degraded): array
    {
        $kept = [];
        $dropped = 0;
        $errorPreserved = 0;
        $highLatencyPreserved = 0;
        $costAnomalyPreserved = 0;
        $totalErrors = 0;
        $totalCostCents = 0;

        $sampleRateBps = (int) $validated['sample_rate_bps'];
        $latencyThreshold = (int) $validated['latency_threshold_ms'];
        $costThreshold = (int) $validated['cost_anomaly_threshold_cents'];

        foreach ($validated['spans'] as $span) {
            $isError = (bool) $span['has_error'] || (int) $span['status_code'] >= 500;
            $isHighLatency = (int) $span['latency_ms'] >= $latencyThreshold;
            $isCostAnomaly = (int) $span['cost_cents'] >= $costThreshold;
            $totalCostCents += (int) $span['cost_cents'];
            if ($isError) {
                $totalErrors++;
            }

            $reason = null;
            if ($isError) {
                $reason = 'tail_error_preserve_100pct';
                $errorPreserved++;
            } elseif ($isHighLatency) {
                $reason = 'tail_high_latency_preserve';
                $highLatencyPreserved++;
            } elseif ($isCostAnomaly) {
                $reason = 'tail_cost_anomaly_preserve';
                $costAnomalyPreserved++;
            } elseif (! $degraded) {
                // Deterministic SHA-256 head-sampling bucket in 0..9999
                $bucketHex = substr(hash('sha256', $tenantId . '|' . $span['trace_id']), 0, 8);
                $bucket = (int) (hexdec($bucketHex) % 10000);
                if ($bucket < $sampleRateBps) {
                    $reason = 'head_sampled_baseline';
                }
            }

            if ($reason !== null) {
                $kept[] = [
                    'trace_id' => $span['trace_id'],
                    'reason' => $reason,
                    'status_code' => $span['status_code'],
                    'latency_ms' => $span['latency_ms'],
                    'cost_cents' => $span['cost_cents'],
                ];
            } else {
                $dropped++;
            }
        }

        $totalSpans = count($validated['spans']);
        $errorRate = $totalSpans > 0 ? ($totalErrors / $totalSpans) : 0.0;
        $allowedErrorBudget = (10000 - (int) $validated['slo_target_bps']) / 10000.0;
        $burnRate = $allowedErrorBudget > 0.0 ? round($errorRate / $allowedErrorBudget, 4) : 0.0;

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'export_mode' => $degraded ? 'local_ring_buffer_fallback' : 'otel_adaptive_pipeline',
            'sampling_summary' => [
                'total_spans' => $totalSpans,
                'kept_count' => count($kept),
                'dropped_count' => $dropped,
                'error_preserved_count' => $errorPreserved,
                'high_latency_preserved_count' => $highLatencyPreserved,
                'cost_anomaly_preserved_count' => $costAnomalyPreserved,
            ],
            'slo' => [
                'slo_target_bps' => (int) $validated['slo_target_bps'],
                'observed_error_rate' => round($errorRate, 6),
                'burn_rate' => $burnRate,
                'alert_triggered' => $burnRate >= 2.0,
            ],
            'usage_metering' => [
                'total_cost_cents' => $totalCostCents,
            ],
            'kept_spans' => $kept,
            'degraded_fallback_used' => $degraded,
        ];
    }
}
