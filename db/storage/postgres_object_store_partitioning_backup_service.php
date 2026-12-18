<?php

declare(strict_types=1);

namespace Db\Storage;

use App\Repositories\StoragePartitionCatalogF17Repository;
use DateTimeImmutable;
use DateTimeZone;
use JsonException;

final class PostgresObjectStorePartitioningBackupService
{
    public const DEGRADED_SLA_MS = 500.0;

    public const STATUS_PLANNED = 'planned';

    public const STATUS_DEGRADED = 'degraded_local_plan';

    private PostgresObjectStorePartitioningBackupSchema $schema;

    private PostgresObjectStorePartitioningBackupAdapter $adapter;

    private TenantTimePartitionPlanner $planner;

    private ObjectStoreBackupManifest $manifestBuilder;

    private ?StoragePartitionCatalogF17Repository $repository;

    /** @var array<string, array<string, mixed>> */
    private array $memoryStore = [];

    public function __construct(
        PostgresObjectStorePartitioningBackupSchema $schema,
        PostgresObjectStorePartitioningBackupAdapter $adapter,
        TenantTimePartitionPlanner $planner,
        ObjectStoreBackupManifest $manifestBuilder,
        ?StoragePartitionCatalogF17Repository $repository = null
    ) {
        $this->schema = $schema;
        $this->adapter = $adapter;
        $this->planner = $planner;
        $this->manifestBuilder = $manifestBuilder;
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => $this->adapter->isCircuitOpen() ? 'degraded' : 'ok',
            'service' => 'postgres-object-store-partitioning-backup',
            'feature_id' => PostgresObjectStorePartitioningBackupSchema::FEATURE_ID,
            'contract' => $this->schema->metadata(),
            'adapter' => $this->adapter->status(),
            'sla' => [
                'indexed_read_p95_ms' => TenantTimePartitionPlanner::SLA_P95_READ_MS,
                'target_row_scale' => TenantTimePartitionPlanner::TARGET_ROW_SCALE,
                'degraded_fallback_ms' => self::DEGRADED_SLA_MS,
            ],
            'timestamp' => (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z'),
        ];
    }

    /**
     * @param list<string> $scopes
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function planPartitionAndBackup(
        ?string $tenantIdHeader,
        array $scopes,
        ?string $idempotencyKeyHeader,
        array $input
    ): array {
        $startedAt = hrtime(true);

        $tenantId = TenantAuthorizer::validateTenantId($tenantIdHeader);
        TenantAuthorizer::assertScope($scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $idempotencyKey = $this->schema->validateIdempotencyKey($idempotencyKeyHeader);
        $validated = $this->schema->validatePlanInput($input);

        if ($validated['endpoint_url'] !== null) {
            $this->adapter->assertSafeEndpointUrl($validated['endpoint_url']);
        }

        $requestFingerprint = ChecksumChain::payloadHash([
            'table_name' => $validated['table_name'],
            'range_start' => $validated['range_start'],
            'range_end' => $validated['range_end'],
            'bucket_count' => $validated['bucket_count'],
            'hash_algorithm' => $validated['hash_algorithm'],
            'estimated_total_rows' => $validated['estimated_total_rows'],
            'bucket_uri' => $validated['bucket_uri'],
            'storage_class' => $validated['storage_class'],
            'pitr_retention_days' => $validated['pitr_retention_days'],
            'pitr_target_timestamp' => $validated['pitr_target_timestamp'],
            'chunks' => $validated['chunks'],
            'endpoint_url' => $validated['endpoint_url'],
        ]);

        $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        if ($existing !== null) {
            $existingPayload = $this->decodePayload((string) $existing['payload_json']);
            $existingFingerprint = isset($existingPayload['request_fingerprint']) && is_string($existingPayload['request_fingerprint'])
                ? $existingPayload['request_fingerprint']
                : '';

            if (! hash_equals($existingFingerprint, $requestFingerprint)) {
                throw DomainException::conflict('Idempotency-Key already used with a different partition/backup payload.', [
                    'idempotency_key' => $idempotencyKey,
                    'existing_plan_id' => $existing['id'],
                ], 'IDEMPOTENCY_PAYLOAD_CONFLICT');
            }

            $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

            return [
                'http_status' => 200,
                'replayed' => true,
                'degraded' => isset($existingPayload['degraded']) && $existingPayload['degraded'] === true,
                'latency_ms' => $elapsedMs,
                'degraded_sla_met' => $elapsedMs < self::DEGRADED_SLA_MS,
                'plan' => $this->formatPublicRecord($existing, $existingPayload),
            ];
        }

        $planId = 'spb_' . bin2hex(random_bytes(12));

        $partitionPlan = $this->planner->plan(
            tenantId: $tenantId,
            tableName: $validated['table_name'],
            rangeStart: $validated['range_start'],
            rangeEnd: $validated['range_end'],
            bucketCount: $validated['bucket_count'],
            estimatedTotalRows: $validated['estimated_total_rows'],
            hashAlgorithm: $validated['hash_algorithm']
        );

        /** @var list<array<string, mixed>> $partitions */
        $partitions = is_array($partitionPlan['partitions']) ? $partitionPlan['partitions'] : [];

        $backupManifest = $this->manifestBuilder->buildManifest(
            planId: $planId,
            tenantId: $tenantId,
            bucketUri: $validated['bucket_uri'],
            partitions: $partitions,
            chunks: $validated['chunks'],
            pitrRetentionDays: $validated['pitr_retention_days'],
            pitrTargetTimestamp: $validated['pitr_target_timestamp'],
            storageClass: $validated['storage_class']
        );

        $verification = $this->manifestBuilder->verifyManifest($backupManifest);
        if (! $verification['valid']) {
            throw DomainException::validation('Object-store backup manifest SHA-256 chunk verification failed.', [
                'failed_chunks' => $verification['failed_chunks'],
                'manifest_checksum_valid' => $verification['manifest_checksum_valid'],
            ], 'BACKUP_CHECKSUM_MISMATCH');
        }

        $cloudEvent = $this->schema->buildCloudEvent(
            eventId: $planId,
            tenantId: $tenantId,
            subject: sprintf('storage/partition-plan/%s/%s', $validated['table_name'], $planId),
            data: [
                'plan_id' => $planId,
                'table_name' => $validated['table_name'],
                'tenant_bucket' => $partitionPlan['tenant_routing']['bucket_index'],
                'partition_count' => $partitionPlan['partition_count'],
                'manifest_id' => $backupManifest['manifest_id'],
                'manifest_checksum' => $backupManifest['manifest_checksum'],
                'pitr_retention_days' => $backupManifest['pitr']['retention_days'],
                'sla_p95_ms' => $partitionPlan['sla_verification']['estimated_p95_ms'],
                'sla_met' => $partitionPlan['sla_verification']['sla_met'],
            ],
            idempotencyKey: $idempotencyKey
        );

        $degraded = false;
        $fallbackMode = null;
        if ($validated['force_degraded'] || $this->adapter->isCircuitOpen()) {
            $degraded = true;
            $fallbackMode = 'local_catalog_deferred_sync';
            $syncResult = [
                'synced' => false,
                'mode' => 'degraded_fallback',
                'fallback_mode' => $fallbackMode,
                'circuit_state' => $this->adapter->getCircuitState(),
                'reason' => 'Object-store control plane unavailable or circuit open; partition plan and manifest persisted locally.',
            ];
        } else {
            $syncResult = $this->adapter->syncBackupManifest(
                $backupManifest,
                $cloudEvent,
                $validated['endpoint_url'],
                ['simulate_failure' => $validated['simulate_failure']]
            );

            if (! isset($syncResult['synced']) || $syncResult['synced'] !== true) {
                $degraded = true;
                $fallbackMode = 'local_catalog_deferred_sync';
                $syncResult['fallback_mode'] = $fallbackMode;
            }
        }

        $status = $degraded ? self::STATUS_DEGRADED : self::STATUS_PLANNED;
        $previousChecksum = $this->getLatestAuditChecksum($tenantId);

        $payload = [
            'request_fingerprint' => $requestFingerprint,
            'previous_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
            'degraded' => $degraded,
            'fallback_mode' => $fallbackMode,
            'partition_plan' => $partitionPlan,
            'backup_manifest' => $backupManifest,
            'manifest_verification' => $verification,
            'cloudevent' => $cloudEvent,
            'sync' => $syncResult,
        ];

        $auditChecksum = ChecksumChain::compute($previousChecksum, $tenantId, $planId, $payload);

        $stored = $this->createRecord([
            'id' => $planId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => $status,
            'payload_json' => $this->encodePayload($payload),
            'audit_checksum' => $auditChecksum,
        ]);

        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'http_status' => 201,
            'replayed' => false,
            'degraded' => $degraded,
            'fallback_mode' => $fallbackMode,
            'latency_ms' => $elapsedMs,
            'degraded_sla_met' => $elapsedMs < self::DEGRADED_SLA_MS,
            'plan' => $this->formatPublicRecord($stored, $payload),
        ];
    }

    /**
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function getById(?string $tenantIdHeader, array $scopes, string $id): array
    {
        $tenantId = TenantAuthorizer::validateTenantId($tenantIdHeader);
        TenantAuthorizer::assertScope($scopes, TenantAuthorizer::SCOPE_READ);

        $record = $this->findById($id);
        if ($record === null) {
            throw DomainException::notFound('Storage partition catalog record not found.', [
                'id' => $id,
            ], 'PARTITION_PLAN_NOT_FOUND');
        }

        TenantAuthorizer::assertTenantOwnership($tenantId, (string) $record['tenant_id']);

        $payload = $this->decodePayload((string) $record['payload_json']);

        return [
            'http_status' => 200,
            'plan' => $this->formatPublicRecord($record, $payload),
        ];
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function formatPublicRecord(array $record, array $payload): array
    {
        $cloudEvent = isset($payload['cloudevent']) && is_array($payload['cloudevent']) ? $payload['cloudevent'] : [];

        return [
            'id' => (string) $record['id'],
            'tenant_id' => (string) $record['tenant_id'],
            'idempotency_key' => (string) $record['idempotency_key'],
            'status' => (string) $record['status'],
            'degraded' => isset($payload['degraded']) && $payload['degraded'] === true,
            'audit_checksum' => (string) $record['audit_checksum'],
            'previous_checksum' => isset($payload['previous_checksum']) && is_string($payload['previous_checksum'])
                ? $payload['previous_checksum']
                : ChecksumChain::GENESIS_HASH,
            'cloudevent_valid' => $this->schema->validateCloudEventEnvelope($cloudEvent),
            'partition_plan' => isset($payload['partition_plan']) && is_array($payload['partition_plan']) ? $payload['partition_plan'] : [],
            'backup_manifest' => isset($payload['backup_manifest']) && is_array($payload['backup_manifest']) ? $payload['backup_manifest'] : [],
            'manifest_verification' => isset($payload['manifest_verification']) && is_array($payload['manifest_verification']) ? $payload['manifest_verification'] : [],
            'cloudevent' => $cloudEvent,
            'sync' => isset($payload['sync']) && is_array($payload['sync']) ? $payload['sync'] : [],
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        }

        foreach ($this->memoryStore as $record) {
            if ($record['tenant_id'] === $tenantId && $record['idempotency_key'] === $idempotencyKey) {
                return $record;
            }
        }

        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findById(string $id): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findById($id);
        }

        return $this->memoryStore[$id] ?? null;
    }

    private function getLatestAuditChecksum(string $tenantId): ?string
    {
        if ($this->repository !== null) {
            return $this->repository->latestAuditChecksumForTenant($tenantId);
        }

        $latest = null;
        foreach ($this->memoryStore as $record) {
            if ($record['tenant_id'] === $tenantId && is_string($record['audit_checksum'])) {
                $latest = $record['audit_checksum'];
            }
        }

        return $latest;
    }

    /**
     * @param array<string, mixed> $attributes
     * @return array<string, mixed>
     */
    private function createRecord(array $attributes): array
    {
        if ($this->repository !== null) {
            return $this->repository->create($attributes);
        }

        $id = (string) $attributes['id'];
        $this->memoryStore[$id] = $attributes;

        return $attributes;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function encodePayload(array $payload): string
    {
        try {
            return json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw DomainException::validation('Failed to encode partition catalog payload JSON.', [
                'reason' => $exception->getMessage(),
            ]);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function decodePayload(string $payloadJson): array
    {
        try {
            $decoded = json_decode($payloadJson, true, 512, JSON_THROW_ON_ERROR);

            return is_array($decoded) ? $decoded : [];
        } catch (JsonException) {
            return [];
        }
    }
}
