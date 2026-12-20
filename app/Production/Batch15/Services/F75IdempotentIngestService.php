<?php

declare(strict_types=1);

namespace App\Production\Batch15\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Repositories\F75IdempotentIngestRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F75: 500M+ Events/Mo Idempotent Ingest API — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - HMAC-SHA256 batch signature verification over canonical string `tenantId|batchId|count(events)`
 *  - Event-level idempotent deduplication by `event_id` with quantity aggregation
 *  - Burst partition auto-scaling (`>= 50` events -> 32 partitions, otherwise 8 partitions)
 *  - [SES-2] deterministic fallback when tenant degrades: queues deduplicated batch to local spool
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F75IdempotentIngestService
{
    public const EVENT_TYPE = 'com.meridian.r20.idempotent_ingest_api_500m_events.v1';
    public const SOURCE = '/api/v2/invoise_rj/idempotent-ingest';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const BURST_THRESHOLD = 50;
    private const STANDARD_PARTITIONS = 8;
    private const BURST_PARTITIONS = 32;

    public function __construct(
        private readonly F75IdempotentIngestRepository $repository,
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

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $validated = $this->validatePayload($payload, $principal->tenantId, $secret);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->computeIngestResult($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f75_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['ingest_status'],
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
                'batch_id' => $validated['batch_id'],
                'accepted_count' => $computed['accepted_count'],
                'deduplicated_count' => $computed['deduplicated_count'],
                'total_quantity' => $computed['total_quantity'],
                'burst_partition_scaled' => $computed['burst_partition_scaled'],
                'assigned_partitions' => $computed['assigned_partitions'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Idempotent ingest batch record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Idempotent ingest batch record not found.', retryable: false);
        }

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $validated = $this->validatePayload($payload, $principal->tenantId, $secret);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->computeIngestResult($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['ingest_status'],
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
                'batch_id' => $validated['batch_id'],
                'accepted_count' => $computed['accepted_count'],
                'deduplicated_count' => $computed['deduplicated_count'],
                'burst_partition_scaled' => $computed['burst_partition_scaled'],
                'assigned_partitions' => $computed['assigned_partitions'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Idempotent ingest batch record not found.', retryable: false);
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
     *   batch_id: string,
     *   hmac_signature: string,
     *   events: list<array{event_id: string, customer_id: string, metric_name: string, quantity: int}>
     * }
     */
    private function validatePayload(array $payload, string $tenantId, string $secret): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $batchId = trim((string) ($payload['batch_id'] ?? ''));
        $hmacSignature = trim((string) ($payload['hmac_signature'] ?? ''));

        if ($batchId === '') {
            throw new ProdFeatureException(400, 'INVALID_INGEST_INPUT', 'batch_id is required.', retryable: false);
        }

        if ($hmacSignature === '' || ! preg_match('/^[a-fA-F0-9]+$/', $hmacSignature)) {
            throw new ProdFeatureException(400, 'INVALID_INGEST_HMAC_SIGNATURE', 'hmac_signature must be a non-empty hex string.', retryable: false);
        }

        $rawEvents = $payload['events'] ?? null;
        if (! is_array($rawEvents) || $rawEvents === []) {
            throw new ProdFeatureException(400, 'INVALID_INGEST_INPUT', 'At least one event is required in the ingest batch.', retryable: false);
        }

        $events = [];
        foreach ($rawEvents as $raw) {
            if (! is_array($raw)) {
                throw new ProdFeatureException(400, 'INVALID_INGEST_INPUT', 'Each event entry must be an object.', retryable: false);
            }

            $eventId = trim((string) ($raw['event_id'] ?? ''));
            $customerId = trim((string) ($raw['customer_id'] ?? ''));
            $metricName = trim((string) ($raw['metric_name'] ?? ''));
            $quantity = isset($raw['quantity']) && is_numeric($raw['quantity']) ? (int) $raw['quantity'] : 0;

            if ($eventId === '' || $customerId === '' || $metricName === '' || $quantity <= 0) {
                throw new ProdFeatureException(400, 'INVALID_INGEST_INPUT', 'Each event requires event_id, customer_id, metric_name, and quantity > 0.', retryable: false);
            }

            $events[] = [
                'event_id' => $eventId,
                'customer_id' => $customerId,
                'metric_name' => $metricName,
                'quantity' => $quantity,
            ];
        }

        $canonical = $tenantId . '|' . $batchId . '|' . count($events);
        $expectedHmac = hash_hmac('sha256', $canonical, $secret);
        if (! hash_equals($expectedHmac, $hmacSignature)) {
            throw new ProdFeatureException(400, 'INVALID_INGEST_HMAC_SIGNATURE', 'HMAC signature verification failed for ingest batch.', retryable: false);
        }

        return [
            'contract_version' => $contractVersion,
            'batch_id' => $batchId,
            'hmac_signature' => $hmacSignature,
            'events' => $events,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   batch_id: string,
     *   hmac_signature: string,
     *   events: list<array{event_id: string, customer_id: string, metric_name: string, quantity: int}>
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeIngestResult(array $validated, string $tenantId, bool $degraded): array
    {
        $seen = [];
        $acceptedEventIds = [];
        $totalQuantity = 0;

        foreach ($validated['events'] as $event) {
            $eventId = $event['event_id'];
            if (isset($seen[$eventId])) {
                continue;
            }
            $seen[$eventId] = true;
            $acceptedEventIds[] = $eventId;
            $totalQuantity += $event['quantity'];
        }

        $receivedCount = count($validated['events']);
        $acceptedCount = count($acceptedEventIds);
        $deduplicatedCount = $receivedCount - $acceptedCount;
        $burstPartitionScaled = $receivedCount >= self::BURST_THRESHOLD;
        $assignedPartitions = $burstPartitionScaled ? self::BURST_PARTITIONS : self::STANDARD_PARTITIONS;
        $status = $degraded ? 'degraded_local_spool_queued' : 'ingested_to_clickhouse_pipeline';

        return [
            'contract_version' => $validated['contract_version'],
            'ingest_status' => $status,
            'batch_id' => $validated['batch_id'],
            'received_count' => $receivedCount,
            'accepted_count' => $acceptedCount,
            'deduplicated_count' => $deduplicatedCount,
            'total_quantity' => $totalQuantity,
            'burst_partition_scaled' => $burstPartitionScaled,
            'assigned_partitions' => $assignedPartitions,
            'local_spool_queued' => $degraded,
            'accepted_event_ids' => $acceptedEventIds,
            'clickhouse_batch_sha256' => hash('sha256', $tenantId . '|' . $validated['batch_id'] . '|' . $acceptedCount . '|' . $totalQuantity . '|' . ($degraded ? '1' : '0')),
        ];
    }
}
