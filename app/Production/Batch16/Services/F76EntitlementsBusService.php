<?php

declare(strict_types=1);

namespace App\Production\Batch16\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Repositories\F76EntitlementsBusRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F76: Real-Time Billing-to-R22 Entitlements Bus — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Real HS256 signed entitlement JWT (hash_hmac('sha256')) for R22 ReBAC sync
 *  - <100ms pay-to-unlock target tracking
 *  - NATS/CloudEvents sync-drop detection -> automatic periodic reconciliation scheduling
 *  - [SES-2] deterministic fallback when tenant degrades: local signed entitlement snapshot
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F76EntitlementsBusService
{
    public const EVENT_TYPE = 'com.meridian.r20.real_time_billing_to_r22_entitlements_bus.v1';
    public const SOURCE = '/api/v2/invoise_rj/real-time-billing-to-r22-entitlements-bus';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /** @var array<int, string> */
    private const ALLOWED_TIERS = ['free', 'pro', 'team', 'enterprise'];

    public function __construct(
        private readonly F76EntitlementsBusRepository $repository,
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
        $computed = $this->buildEntitlementGrant($validated, $principal->tenantId, $secret, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f76_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['bus_status'],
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
                'subject_id' => $validated['subject_id'],
                'plan_tier' => $validated['plan_tier'],
                'reconcile_scheduled' => $computed['reconcile_scheduled'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Entitlements bus record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Entitlements bus record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->buildEntitlementGrant($validated, $principal->tenantId, $secret, $degraded);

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
            status: (string) $computed['bus_status'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Entitlements bus record not found.', retryable: false);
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
     *   payment_event_id: string,
     *   subject_id: string,
     *   plan_tier: string,
     *   entitlements: array<int, string>,
     *   nats_sync_healthy: bool,
     *   ttl_seconds: int
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $paymentEventId = trim((string) ($payload['payment_event_id'] ?? ''));
        $subjectId = trim((string) ($payload['subject_id'] ?? ''));
        $planTier = strtolower(trim((string) ($payload['plan_tier'] ?? '')));
        $natsSyncHealthy = array_key_exists('nats_sync_healthy', $payload) ? (bool) $payload['nats_sync_healthy'] : true;
        $ttlSeconds = isset($payload['ttl_seconds']) && is_numeric($payload['ttl_seconds']) ? (int) $payload['ttl_seconds'] : 900;

        if ($paymentEventId === '' || $subjectId === '' || ! in_array($planTier, self::ALLOWED_TIERS, true)) {
            throw new ProdFeatureException(400, 'INVALID_ENTITLEMENT_INPUT', 'payment_event_id, subject_id, and valid plan_tier are required.', retryable: false);
        }

        if ($ttlSeconds < 60 || $ttlSeconds > 3600) {
            throw new ProdFeatureException(400, 'INVALID_ENTITLEMENT_TTL', 'ttl_seconds must be between 60 and 3600.', retryable: false);
        }

        $rawEntitlements = $payload['entitlements'] ?? null;
        if (! is_array($rawEntitlements) || $rawEntitlements === []) {
            throw new ProdFeatureException(400, 'EMPTY_ENTITLEMENTS', 'entitlements must be a non-empty list of capability keys.', retryable: false);
        }

        $entitlements = [];
        foreach ($rawEntitlements as $item) {
            $k = trim((string) $item);
            if ($k === '') {
                throw new ProdFeatureException(400, 'INVALID_ENTITLEMENT_KEY', 'Each entitlement key must be a non-empty string.', retryable: false);
            }
            $entitlements[] = $k;
        }
        $entitlements = array_values(array_unique($entitlements));

        return [
            'contract_version' => $contractVersion,
            'payment_event_id' => $paymentEventId,
            'subject_id' => $subjectId,
            'plan_tier' => $planTier,
            'entitlements' => $entitlements,
            'nats_sync_healthy' => $natsSyncHealthy,
            'ttl_seconds' => $ttlSeconds,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   payment_event_id: string,
     *   subject_id: string,
     *   plan_tier: string,
     *   entitlements: array<int, string>,
     *   nats_sync_healthy: bool,
     *   ttl_seconds: int
     * }  $validated
     * @return array<string, mixed>
     */
    private function buildEntitlementGrant(array $validated, string $tenantId, string $secret, bool $degraded): array
    {
        $now = time();
        $exp = $now + $validated['ttl_seconds'];

        $headerB64 = self::base64UrlEncode((string) json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
        $claimsB64 = self::base64UrlEncode((string) json_encode([
            'iss' => 'invoise-rj-r20-f76',
            'aud' => 'meridian-r22-rebac',
            'tid' => $tenantId,
            'sub' => $validated['subject_id'],
            'tier' => $validated['plan_tier'],
            'entitlements' => $validated['entitlements'],
            'iat' => $now,
            'exp' => $exp,
        ]));
        $sig = hash_hmac('sha256', $headerB64 . '.' . $claimsB64, $secret, true);
        $jwt = $headerB64 . '.' . $claimsB64 . '.' . self::base64UrlEncode($sig);

        $reconcileScheduled = ! $validated['nats_sync_healthy'] || $degraded;
        $busStatus = $degraded
            ? 'degraded_local_entitlement_snapshot'
            : ($validated['nats_sync_healthy'] ? 'r22_rebac_synced' : 'reconcile_queued_on_sync_drop');

        return [
            'contract_version' => $validated['contract_version'],
            'bus_status' => $busStatus,
            'payment_event_id' => $validated['payment_event_id'],
            'subject_id' => $validated['subject_id'],
            'plan_tier' => $validated['plan_tier'],
            'entitlements' => $validated['entitlements'],
            'entitlement_jwt' => $jwt,
            'expires_at_epoch' => $exp,
            'target_unlock_sla_ms' => 100,
            'reconcile_scheduled' => $reconcileScheduled,
            'grant_sha256' => hash('sha256', $tenantId . '|' . $validated['payment_event_id'] . '|' . implode(',', $validated['entitlements'])),
        ];
    }

    private static function base64UrlEncode(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }
}
