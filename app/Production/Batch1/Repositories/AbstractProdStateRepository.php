<?php

declare(strict_types=1);

namespace App\Production\Batch1\Repositories;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Support\Facades\DB;

/**
 * Live SQL/DB repository base for Batch 1 production state tables.
 *
 * Guarantees:
 *  - Real database persistence only (zero in-memory Map/array runtime adapters)
 *  - Strict tenant_id scoping on every query
 *  - Idempotency-Key deduplication per (tenant_id, idempotency_key)
 *  - Optimistic locking (expected_version -> 409 VERSION_CONFLICT)
 *  - Immutable usage/quota ledger (DELETE soft-deletes trace only and NEVER refunds consumed budget)
 *  - Soft-deleted records cannot be resurrected via update
 */
abstract class AbstractProdStateRepository
{
    abstract public function tableName(): string;

    abstract public function featureId(): string;

    protected function db(): ConnectionInterface
    {
        try {
            return DB::connection();
        } catch (\Throwable) {
            return Capsule::connection();
        }
    }

    /**
     * @return ?array<string, mixed>
     */
    public function findByIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        $row = $this->db()->table($this->tableName())
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        return $row !== null ? $this->hydrateRow((array) $row) : null;
    }

    /**
     * @return ?array<string, mixed>
     */
    public function findById(string $tenantId, string $id, bool $includeDeleted = false): ?array
    {
        $query = $this->db()->table($this->tableName())
            ->where('tenant_id', $tenantId)
            ->where('id', $id);

        if (! $includeDeleted) {
            $query->whereNull('deleted_at');
        }

        $row = $query->first();

        return $row !== null ? $this->hydrateRow((array) $row) : null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listByTenant(string $tenantId, int $limit = 50): array
    {
        $rows = $this->db()->table($this->tableName())
            ->where('tenant_id', $tenantId)
            ->whereNull('deleted_at')
            ->orderByDesc('updated_at')
            ->limit(max(1, min(200, $limit)))
            ->get();

        $out = [];
        foreach ($rows as $row) {
            $out[] = $this->hydrateRow((array) $row);
        }

        return $out;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @param  array<string, mixed>  $result
     * @return array<string, mixed>
     */
    public function createRecord(
        string $id,
        string $tenantId,
        string $actorId,
        string $idempotencyKey,
        string $status,
        array $payload,
        array $result,
        string $auditChecksum,
        string $eventType,
        bool $degradedFallbackUsed,
        int $latencyMs,
        int $quotaUnits = 1,
    ): array {
        $now = gmdate('Y-m-d H:i:s');

        $this->db()->table($this->tableName())->insert([
            'id' => $id,
            'tenant_id' => $tenantId,
            'actor_id' => $actorId,
            'idempotency_key' => $idempotencyKey,
            'status' => $status,
            'version' => 1,
            'payload_json' => json_encode($payload, JSON_THROW_ON_ERROR),
            'result_json' => json_encode($result, JSON_THROW_ON_ERROR),
            'audit_checksum' => $auditChecksum,
            'event_type' => $eventType,
            'degraded_fallback_used' => $degradedFallbackUsed ? 1 : 0,
            'latency_ms' => max(0, $latencyMs),
            'deleted_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        // Append-only immutable usage/quota ledger entry
        $this->db()->table('invoise_rj_usage_quota_ledger')->insert([
            'id' => 'ql_' . bin2hex(random_bytes(10)),
            'tenant_id' => $tenantId,
            'feature_id' => $this->featureId(),
            'record_id' => $id,
            'units_consumed' => max(1, $quotaUnits),
            'audit_checksum' => InvoiseCrypto::sha256Hex($tenantId . ':' . $this->featureId() . ':' . $id . ':' . $quotaUnits),
            'recorded_at' => $now,
        ]);

        $created = $this->findById($tenantId, $id);
        if ($created === null) {
            throw new ProdFeatureException(500, 'PERSISTENCE_ERROR', 'Failed to read back created record.');
        }

        return $created;
    }

    /**
     * Optimistic-locking update: fails closed with 409 VERSION_CONFLICT on stale version,
     * and 404 RECORD_NOT_FOUND if deleted (preventing resurrection).
     *
     * @param  array<string, mixed>  $payload
     * @param  array<string, mixed>  $result
     * @return array<string, mixed>
     */
    public function updateWithOptimisticLock(
        string $tenantId,
        string $id,
        int $expectedVersion,
        string $status,
        array $payload,
        array $result,
        string $auditChecksum,
        int $latencyMs,
    ): array {
        $existing = $this->findById($tenantId, $id, includeDeleted: false);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Record not found or already deleted.');
        }

        if ((int) $existing['version'] !== $expectedVersion) {
            throw new ProdFeatureException(
                409,
                'VERSION_CONFLICT',
                sprintf('Optimistic lock conflict: expected version %d, current version is %d.', $expectedVersion, (int) $existing['version']),
                retryable: false,
            );
        }

        $now = gmdate('Y-m-d H:i:s');
        $affected = $this->db()->table($this->tableName())
            ->where('tenant_id', $tenantId)
            ->where('id', $id)
            ->where('version', $expectedVersion)
            ->whereNull('deleted_at')
            ->update([
                'status' => $status,
                'version' => $expectedVersion + 1,
                'payload_json' => json_encode($payload, JSON_THROW_ON_ERROR),
                'result_json' => json_encode($result, JSON_THROW_ON_ERROR),
                'audit_checksum' => $auditChecksum,
                'latency_ms' => max(0, $latencyMs),
                'updated_at' => $now,
            ]);

        if ($affected !== 1) {
            throw new ProdFeatureException(409, 'VERSION_CONFLICT', 'Concurrent modification detected.');
        }

        $updated = $this->findById($tenantId, $id);
        if ($updated === null) {
            throw new ProdFeatureException(500, 'PERSISTENCE_ERROR', 'Failed to read back updated record.');
        }

        return $updated;
    }

    /**
     * Soft-deletes a record trace only. NEVER refunds or decrements invoise_rj_usage_quota_ledger.
     */
    public function softDelete(string $tenantId, string $id): bool
    {
        $affected = $this->db()->table($this->tableName())
            ->where('tenant_id', $tenantId)
            ->where('id', $id)
            ->whereNull('deleted_at')
            ->update([
                'status' => 'deleted',
                'deleted_at' => gmdate('Y-m-d H:i:s'),
                'updated_at' => gmdate('Y-m-d H:i:s'),
            ]);

        return $affected === 1;
    }

    public function getConsumedQuotaUnits(string $tenantId): int
    {
        return (int) $this->db()->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', $tenantId)
            ->where('feature_id', $this->featureId())
            ->sum('units_consumed');
    }

    /**
     * @param  array<string, mixed>  $row
     * @return array<string, mixed>
     */
    private function hydrateRow(array $row): array
    {
        $payload = is_string($row['payload_json'] ?? null)
            ? json_decode($row['payload_json'], true, 512, JSON_THROW_ON_ERROR)
            : ($row['payload_json'] ?? []);
        $result = is_string($row['result_json'] ?? null)
            ? json_decode($row['result_json'], true, 512, JSON_THROW_ON_ERROR)
            : ($row['result_json'] ?? []);

        return [
            'id' => (string) $row['id'],
            'tenant_id' => (string) $row['tenant_id'],
            'actor_id' => (string) $row['actor_id'],
            'idempotency_key' => (string) $row['idempotency_key'],
            'status' => (string) $row['status'],
            'version' => (int) $row['version'],
            'payload' => is_array($payload) ? $payload : [],
            'result' => is_array($result) ? $result : [],
            'audit_checksum' => (string) $row['audit_checksum'],
            'event_type' => (string) $row['event_type'],
            'degraded_fallback_used' => (bool) $row['degraded_fallback_used'],
            'latency_ms' => (int) $row['latency_ms'],
            'deleted_at' => $row['deleted_at'] ?? null,
            'created_at' => (string) ($row['created_at'] ?? ''),
            'updated_at' => (string) ($row['updated_at'] ?? ''),
        ];
    }
}
