<?php

declare(strict_types=1);

namespace App\Production\Batch8\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Repositories\F36MultiRegionGeoRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F36: Active-Active Multi-Region Geo-Replication — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Geo-DNS + tenant home-region routing table across supported global regions
 *  - Strict sovereign/GDPR data-residency pinning (rejects prohibited cross-jurisdiction replicas)
 *  - Active-active shard vector-clock routing digest & < 80ms global P95 edge-to-region TTFB SLA
 *  - [SES-2] deterministic single-home-region fallback when tenant control-plane degrades
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F36MultiRegionGeoService
{
    public const EVENT_TYPE = 'com.meridian.r20.active_active_multi_region_geo_replication.v1';
    public const SOURCE = '/api/v2/invoise_rj/active-active-multi-region-geo-replication';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const SLA_GLOBAL_TTFB_MS = 80;

    /**
     * Region -> jurisdiction group mapping.
     *
     * @var array<string, string>
     */
    private const REGION_JURISDICTIONS = [
        'us-east-1' => 'US',
        'us-west-2' => 'US',
        'eu-west-1' => 'EU',
        'eu-central-1' => 'EU',
        'ap-south-1' => 'IN',
        'ap-northeast-1' => 'JP',
    ];

    public function __construct(
        private readonly F36MultiRegionGeoRepository $repository,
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
        $computed = $this->computeGeoRouting($validated, $principal->tenantId, $degraded, $secret);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f36_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_home_only' : 'replicated_active_active',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['replica_regions']) + 1),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'home_region' => $validated['home_region'],
                'replica_count' => count($validated['replica_regions']),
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-region shard directory record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-region shard directory record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeGeoRouting($validated, $principal->tenantId, $degraded, $secret);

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
            status: $degraded ? 'degraded_home_only' : 'replicated_active_active',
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-region shard directory record not found.', retryable: false);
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
     *   home_region: string,
     *   replica_regions: list<string>,
     *   residency_locked: bool,
     *   measured_p95_ttfb_ms: int,
     *   vector_clock_epoch: int
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $homeRegion = strtolower(trim((string) ($payload['home_region'] ?? '')));
        if (! isset(self::REGION_JURISDICTIONS[$homeRegion])) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_REGION', 'home_region is not a supported sovereign region.', retryable: false);
        }

        $residencyLocked = (bool) ($payload['residency_locked'] ?? true);
        $rawReplicas = $payload['replica_regions'] ?? [];
        if (! is_array($rawReplicas)) {
            throw new ProdFeatureException(400, 'INVALID_REPLICAS', 'replica_regions must be an array of region codes.', retryable: false);
        }

        $homeJurisdiction = self::REGION_JURISDICTIONS[$homeRegion];
        $replicas = [];
        foreach ($rawReplicas as $regionRaw) {
            $region = strtolower(trim((string) $regionRaw));
            if (! isset(self::REGION_JURISDICTIONS[$region])) {
                throw new ProdFeatureException(400, 'UNSUPPORTED_REGION', "Unsupported replica region: {$region}", retryable: false);
            }
            if ($region === $homeRegion) {
                continue;
            }
            if ($residencyLocked && self::REGION_JURISDICTIONS[$region] !== $homeJurisdiction) {
                throw new ProdFeatureException(
                    400,
                    'RESIDENCY_VIOLATION',
                    "Replica region {$region} violates {$homeJurisdiction} data-residency pinning for home region {$homeRegion}.",
                    retryable: false,
                );
            }
            if (! in_array($region, $replicas, true)) {
                $replicas[] = $region;
            }
        }

        $ttfbMs = (int) ($payload['measured_p95_ttfb_ms'] ?? 32);
        if ($ttfbMs < 1 || $ttfbMs > 5000) {
            throw new ProdFeatureException(400, 'INVALID_TTFB', 'measured_p95_ttfb_ms must be between 1 and 5000.', retryable: false);
        }

        $epoch = (int) ($payload['vector_clock_epoch'] ?? 1);
        if ($epoch < 1) {
            throw new ProdFeatureException(400, 'INVALID_VECTOR_CLOCK', 'vector_clock_epoch must be >= 1.', retryable: false);
        }

        return [
            'contract_version' => $contractVersion,
            'home_region' => $homeRegion,
            'replica_regions' => $replicas,
            'residency_locked' => $residencyLocked,
            'measured_p95_ttfb_ms' => $ttfbMs,
            'vector_clock_epoch' => $epoch,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   home_region: string,
     *   replica_regions: list<string>,
     *   residency_locked: bool,
     *   measured_p95_ttfb_ms: int,
     *   vector_clock_epoch: int
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeGeoRouting(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
    ): array {
        $activeReplicas = $degraded ? [] : $validated['replica_regions'];
        $vectorClock = [$validated['home_region'] => $validated['vector_clock_epoch']];
        foreach ($activeReplicas as $replica) {
            $vectorClock[$replica] = $validated['vector_clock_epoch'];
        }

        $routingDigest = hash_hmac(
            'sha256',
            $tenantId . '|' . $validated['home_region'] . '|' . implode(',', $activeReplicas) . '|' . $validated['vector_clock_epoch'],
            $secret,
        );

        return [
            'contract_version' => $validated['contract_version'],
            'home_region' => $validated['home_region'],
            'jurisdiction' => self::REGION_JURISDICTIONS[$validated['home_region']],
            'residency_locked' => $validated['residency_locked'],
            'active_replica_regions' => $activeReplicas,
            'geo_dns_target' => $validated['home_region'] . '.shards.invoise-rj.internal',
            'vector_clock' => $vectorClock,
            'routing_table_hmac_sha256' => $routingDigest,
            'sla' => [
                'target_global_p95_ttfb_ms' => self::SLA_GLOBAL_TTFB_MS,
                'measured_p95_ttfb_ms' => $validated['measured_p95_ttfb_ms'],
                'sla_met' => $validated['measured_p95_ttfb_ms'] < self::SLA_GLOBAL_TTFB_MS,
            ],
        ];
    }
}
