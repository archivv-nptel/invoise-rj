<?php

declare(strict_types=1);

namespace App\Production\Batch5\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Repositories\F21EdgeCacheRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F21: Edge Caching, Streaming & Latency Optimization — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Request coalescing (singleflight) collapsing concurrent identical tenant-scoped keys
 *  - Adaptive bounded LRU cache simulation with eviction tracking and hit-rate metrics
 *  - P95 latency reduction computation against >= 40% SLA target
 *  - [SES-2] deterministic stale-while-revalidate fallback when edge/Redis degrades
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F21EdgeCacheService
{
    public const EVENT_TYPE = 'com.meridian.r20.edge_caching_streaming_latency_optimization.v1';
    public const SOURCE = '/api/v2/invoise_rj/edge-caching-streaming-latency-optimization';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F21EdgeCacheRepository $repository,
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
        $computed = $this->evaluateEdgeCache($validated, $principal->tenantId, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f21_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'stale_while_revalidate' : 'optimized',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['requests'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'route_key' => $validated['route_key'],
                'p95_reduction_pct' => $computed['sla']['p95_reduction_pct'],
                'coalesced_requests' => $computed['singleflight']['coalesced_count'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Edge cache benchmark record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Edge cache benchmark record not found.', retryable: false);
        }

        $merged = array_merge($existing['payload'], $payload);
        $validated = $this->validatePayload($merged);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->evaluateEdgeCache($validated, $principal->tenantId, $degraded);
        $newStatus = isset($payload['status']) && $payload['status'] === 'purged' ? 'purged' : ($degraded ? 'stale_while_revalidate' : 'optimized');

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
            ['status' => $newStatus, 'version' => $updated['version'], 'audit_checksum' => $checksum],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Edge cache benchmark record not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function validatePayload(array $payload): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'INVALID_CONTRACT_VERSION', 'contract_version must be internal.core.v1.', retryable: false);
        }

        $routeKey = trim((string) ($payload['route_key'] ?? ''));
        if ($routeKey === '' || strlen($routeKey) > 160) {
            throw new ProdFeatureException(400, 'INVALID_ROUTE_KEY', 'route_key must be 1..160 characters.', retryable: false);
        }

        $ttl = (int) ($payload['cache_ttl_seconds'] ?? 60);
        if ($ttl < 1 || $ttl > 86400) {
            throw new ProdFeatureException(422, 'INVALID_CACHE_TTL', 'cache_ttl_seconds must be between 1 and 86400.', retryable: false);
        }

        $lruCapacity = (int) ($payload['lru_capacity'] ?? 100);
        if ($lruCapacity < 1 || $lruCapacity > 100000) {
            throw new ProdFeatureException(422, 'INVALID_LRU_CAPACITY', 'lru_capacity must be between 1 and 100000.', retryable: false);
        }

        $baselineP95 = (int) ($payload['baseline_p95_ms'] ?? 0);
        $optimizedP95 = (int) ($payload['optimized_p95_ms'] ?? 0);
        if ($baselineP95 < 1 || $optimizedP95 < 0) {
            throw new ProdFeatureException(422, 'INVALID_LATENCY_METRICS', 'baseline_p95_ms must be >= 1 and optimized_p95_ms >= 0.', retryable: false);
        }

        $rawRequests = $payload['requests'] ?? [];
        if (! is_array($rawRequests) || $rawRequests === []) {
            throw new ProdFeatureException(400, 'EMPTY_REQUEST_BATCH', 'requests must be a non-empty array.', retryable: false);
        }

        $requests = [];
        foreach ($rawRequests as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'INVALID_REQUEST_ITEM', "Request item at index {$idx} must be an object.", retryable: false);
            }
            $cacheKey = trim((string) ($item['cache_key'] ?? ''));
            $originMs = (int) ($item['origin_ms'] ?? 0);
            if ($cacheKey === '' || $originMs < 0) {
                throw new ProdFeatureException(422, 'INVALID_REQUEST_ITEM', "Request item at index {$idx} requires cache_key and origin_ms >= 0.", retryable: false);
            }
            $requests[] = ['cache_key' => $cacheKey, 'origin_ms' => $originMs];
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'route_key' => $routeKey,
            'cache_ttl_seconds' => $ttl,
            'lru_capacity' => $lruCapacity,
            'baseline_p95_ms' => $baselineP95,
            'optimized_p95_ms' => $optimizedP95,
            'requests' => $requests,
        ];
    }

    /**
     * @param  array<string, mixed>  $validated
     * @return array<string, mixed>
     */
    private function evaluateEdgeCache(array $validated, string $tenantId, bool $degraded): array
    {
        $lruCapacity = (int) $validated['lru_capacity'];
        /** @var array<string, int> $lru */
        $lru = [];
        $hits = 0;
        $misses = 0;
        $evictions = 0;
        $originCalls = 0;
        $coalesced = 0;
        $savedOriginMs = 0;

        /** @var array<int, array{cache_key: string, origin_ms: int}> $requests */
        $requests = $validated['requests'];
        foreach ($requests as $req) {
            $scopedKey = hash('sha256', $tenantId . ':' . $validated['route_key'] . ':' . $req['cache_key']);
            if (array_key_exists($scopedKey, $lru)) {
                $hits++;
                $coalesced++;
                $savedOriginMs += $req['origin_ms'];
                unset($lru[$scopedKey]);
                $lru[$scopedKey] = 1;
            } else {
                $misses++;
                $originCalls++;
                if (count($lru) >= $lruCapacity) {
                    $oldest = array_key_first($lru);
                    if ($oldest !== null) {
                        unset($lru[$oldest]);
                        $evictions++;
                    }
                }
                $lru[$scopedKey] = 1;
            }
        }

        $total = count($requests);
        $baselineP95 = (int) $validated['baseline_p95_ms'];
        $optimizedP95 = (int) $validated['optimized_p95_ms'];
        $reductionPct = round((($baselineP95 - $optimizedP95) / $baselineP95) * 100.0, 2);

        return [
            'singleflight' => [
                'total_requests' => $total,
                'origin_calls' => $originCalls,
                'coalesced_count' => $coalesced,
                'saved_origin_ms' => $savedOriginMs,
            ],
            'lru_cache' => [
                'capacity' => $lruCapacity,
                'entries_retained' => count($lru),
                'hits' => $hits,
                'misses' => $misses,
                'evictions' => $evictions,
                'hit_ratio' => $total > 0 ? round($hits / $total, 4) : 0.0,
            ],
            'sla' => [
                'baseline_p95_ms' => $baselineP95,
                'optimized_p95_ms' => $optimizedP95,
                'p95_reduction_pct' => $reductionPct,
                'target_reduction_pct' => 40.0,
                'meets_sla' => $reductionPct >= 40.0,
            ],
            'degraded_fallback_used' => $degraded,
            'fallback_mode' => $degraded ? 'stale_while_revalidate_local' : 'edge_redis_active',
        ];
    }
}
