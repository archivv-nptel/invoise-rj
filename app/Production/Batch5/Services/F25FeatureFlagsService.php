<?php

declare(strict_types=1);

namespace App\Production\Batch5\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Repositories\F25FeatureFlagsRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F25: R16 Feature Flags & Controlled Rollout SDK — Production Execution Kernel.
 *
 * Contract: contracts.telemetry.otel.v1 (OWN-14)
 * Implements:
 *  - Deterministic SHA-256 sticky bucketing in 0..9999 (zero FNV-1a / MD5)
 *  - Controlled rollout in basis points (0..10000) with kill-switch override
 *  - Strict variant weight validation (sum must equal 10000 bps -> 422 INVALID_VARIANT_WEIGHTS)
 *  - Local SDK evaluation latency measurement against < 2ms SLA
 *  - [SES-2] deterministic safe-default control fallback when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F25FeatureFlagsService
{
    public const EVENT_TYPE = 'com.meridian.r20.r16_feature_flags_controlled_rollout_sdk.v1';
    public const SOURCE = '/api/v2/invoise_rj/r16-feature-flags-controlled-rollout-sdk';
    public const CONTRACT_VERSION = 'contracts.telemetry.otel.v1';
    public const LOCAL_SLA_MS = 2.0;

    public function __construct(
        private readonly F25FeatureFlagsRepository $repository,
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
        $computed = $this->evaluateFlag($validated, $principal->tenantId, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f25_' . bin2hex(random_bytes(10));
        $status = $this->resolveStatus($computed, $degraded);

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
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
                'flag_key' => $validated['flag_key'],
                'subject_id' => $validated['subject_id'],
                'bucket' => $computed['bucket'],
                'enabled' => $computed['enabled'],
                'assigned_variant' => $computed['assigned_variant'],
                'reason' => $computed['reason'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Feature flag assignment record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Feature flag assignment record not found.', retryable: false);
        }

        $basePayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
        $merged = array_merge($basePayload, $payload);
        $validated = $this->validatePayload($merged);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->evaluateFlag($validated, $principal->tenantId, $degraded);
        $newStatus = $this->resolveStatus($computed, $degraded);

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
            status: $newStatus,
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
                'status' => $newStatus,
                'version' => $updated['version'],
                'flag_key' => $validated['flag_key'],
                'enabled' => $computed['enabled'],
                'assigned_variant' => $computed['assigned_variant'],
                'reason' => $computed['reason'],
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array{deleted: bool, id: string, immutable_quota_consumed: int}
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Feature flag assignment record not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *     contract_version: string,
     *     flag_key: string,
     *     subject_id: string,
     *     rollout_bps: int,
     *     kill_switch: bool,
     *     variants: array<int, array{key: string, weight_bps: int}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'INVALID_CONTRACT_VERSION', 'contract_version must be contracts.telemetry.otel.v1.', retryable: false);
        }

        $flagKey = trim((string) ($payload['flag_key'] ?? ''));
        if ($flagKey === '' || strlen($flagKey) > 128) {
            throw new ProdFeatureException(400, 'INVALID_FLAG_KEY', 'flag_key must be 1..128 characters.', retryable: false);
        }

        $subjectId = trim((string) ($payload['subject_id'] ?? ''));
        if ($subjectId === '' || strlen($subjectId) > 128) {
            throw new ProdFeatureException(400, 'INVALID_SUBJECT_ID', 'subject_id must be 1..128 characters.', retryable: false);
        }

        $rolloutBps = (int) ($payload['rollout_bps'] ?? 10000);
        if ($rolloutBps < 0 || $rolloutBps > 10000) {
            throw new ProdFeatureException(422, 'INVALID_ROLLOUT_BPS', 'rollout_bps must be between 0 and 10000.', retryable: false);
        }

        $killSwitch = (bool) ($payload['kill_switch'] ?? false);

        $rawVariants = $payload['variants'] ?? [];
        if (! is_array($rawVariants) || $rawVariants === []) {
            throw new ProdFeatureException(422, 'INVALID_VARIANT_WEIGHTS', 'variants must be a non-empty list whose weight_bps sum to 10000.', retryable: false);
        }

        /** @var array<int, array{key: string, weight_bps: int}> $variants */
        $variants = [];
        $weightSum = 0;
        foreach ($rawVariants as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(422, 'INVALID_VARIANT_WEIGHTS', "Variant at index {$idx} must be an object with key and weight_bps.", retryable: false);
            }

            $key = trim((string) ($item['key'] ?? ''));
            if ($key === '' || strlen($key) > 64) {
                throw new ProdFeatureException(422, 'INVALID_VARIANT_KEY', "Variant key at index {$idx} must be 1..64 characters.", retryable: false);
            }

            $weightBps = (int) ($item['weight_bps'] ?? -1);
            if ($weightBps < 0 || $weightBps > 10000) {
                throw new ProdFeatureException(422, 'INVALID_VARIANT_WEIGHTS', "Variant weight_bps at index {$idx} must be between 0 and 10000.", retryable: false);
            }

            $weightSum += $weightBps;
            $variants[] = ['key' => $key, 'weight_bps' => $weightBps];
        }

        if ($weightSum !== 10000) {
            throw new ProdFeatureException(
                422,
                'INVALID_VARIANT_WEIGHTS',
                sprintf('Variant weights must sum to 10000 bps, got %d.', $weightSum),
                retryable: false,
            );
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'flag_key' => $flagKey,
            'subject_id' => $subjectId,
            'rollout_bps' => $rolloutBps,
            'kill_switch' => $killSwitch,
            'variants' => $variants,
        ];
    }

    /**
     * @param  array{
     *     contract_version: string,
     *     flag_key: string,
     *     subject_id: string,
     *     rollout_bps: int,
     *     kill_switch: bool,
     *     variants: array<int, array{key: string, weight_bps: int}>
     * }  $validated
     * @return array{
     *     contract_version: string,
     *     flag_key: string,
     *     subject_id: string,
     *     hash_algorithm: string,
     *     bucket: int,
     *     rollout_bps: int,
     *     kill_switch: bool,
     *     enabled: bool,
     *     assigned_variant: string,
     *     reason: string,
     *     variants: array<int, array{key: string, weight_bps: int}>,
     *     sla: array{evaluation_latency_ms: float, target_ms: float, meets_sla: bool},
     *     degraded_fallback_used: bool,
     *     fallback_mode: string
     * }
     */
    private function evaluateFlag(array $validated, string $tenantId, bool $degraded): array
    {
        $evalStartNs = hrtime(true);

        $flagKey = $validated['flag_key'];
        $subjectId = $validated['subject_id'];
        $rolloutBps = $validated['rollout_bps'];
        $killSwitch = $validated['kill_switch'];
        $variants = $validated['variants'];

        $hashHex = hash('sha256', $tenantId . ':' . $flagKey . ':' . $subjectId);
        $bucket = ((int) hexdec(substr($hashHex, 0, 8))) % 10000;

        if ($degraded) {
            $enabled = false;
            $assignedVariant = 'control';
            $reason = 'degraded_safe_default';
            $fallbackMode = 'safe_default_control';
        } elseif ($killSwitch) {
            $enabled = false;
            $assignedVariant = 'off';
            $reason = 'kill_switch';
            $fallbackMode = 'sdk_active';
        } elseif ($bucket >= $rolloutBps) {
            $enabled = false;
            $assignedVariant = 'control';
            $reason = 'outside_rollout';
            $fallbackMode = 'sdk_active';
        } else {
            $enabled = true;
            $reason = 'sticky_bucket';
            $fallbackMode = 'sdk_active';
            $assignedVariant = $variants[0]['key'];
            $cumulative = 0;

            foreach ($variants as $variant) {
                $cumulative += $variant['weight_bps'];
                if ($bucket < $cumulative) {
                    $assignedVariant = $variant['key'];
                    break;
                }
            }
        }

        $evalLatencyMs = round((hrtime(true) - $evalStartNs) / 1_000_000, 4);

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'flag_key' => $flagKey,
            'subject_id' => $subjectId,
            'hash_algorithm' => 'sha256',
            'bucket' => $bucket,
            'rollout_bps' => $rolloutBps,
            'kill_switch' => $killSwitch,
            'enabled' => $enabled,
            'assigned_variant' => $assignedVariant,
            'reason' => $reason,
            'variants' => $variants,
            'sla' => [
                'evaluation_latency_ms' => $evalLatencyMs,
                'target_ms' => self::LOCAL_SLA_MS,
                'meets_sla' => $evalLatencyMs < self::LOCAL_SLA_MS,
            ],
            'degraded_fallback_used' => $degraded,
            'fallback_mode' => $fallbackMode,
        ];
    }

    /**
     * @param  array{reason: string}  $computed
     */
    private function resolveStatus(array $computed, bool $degraded): string
    {
        if ($degraded) {
            return 'safe_default_control';
        }

        if ($computed['reason'] === 'kill_switch') {
            return 'killed';
        }

        return 'evaluated';
    }
}
