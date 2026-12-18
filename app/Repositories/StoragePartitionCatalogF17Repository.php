<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\StoragePartitionCatalogF17;

class StoragePartitionCatalogF17Repository
{
    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        $record = StoragePartitionCatalogF17::query()->where('id', $id)->first();
        if ($record === null) {
            return null;
        }

        return $this->toRecordArray($record);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        $record = StoragePartitionCatalogF17::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        if ($record === null) {
            return null;
        }

        return $this->toRecordArray($record);
    }

    public function latestAuditChecksumForTenant(string $tenantId): ?string
    {
        $checksum = StoragePartitionCatalogF17::query()
            ->where('tenant_id', $tenantId)
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->value('audit_checksum');

        return is_string($checksum) && $checksum !== '' ? $checksum : null;
    }

    /**
     * @param array<string, mixed> $attributes
     * @return array<string, mixed>
     */
    public function create(array $attributes): array
    {
        $record = new StoragePartitionCatalogF17();
        $record->id = (string) $attributes['id'];
        $record->tenant_id = (string) $attributes['tenant_id'];
        $record->idempotency_key = (string) $attributes['idempotency_key'];
        $record->status = (string) $attributes['status'];
        $record->payload_json = (string) $attributes['payload_json'];
        $record->audit_checksum = (string) $attributes['audit_checksum'];
        $record->save();

        return $this->toRecordArray($record);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listForTenant(string $tenantId, int $limit = 50): array
    {
        $records = StoragePartitionCatalogF17::query()
            ->where('tenant_id', $tenantId)
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->limit(max(1, min(100, $limit)))
            ->get();

        $results = [];
        foreach ($records as $record) {
            $results[] = $this->toRecordArray($record);
        }

        return $results;
    }

    /**
     * @return array<string, mixed>
     */
    private function toRecordArray(StoragePartitionCatalogF17|\stdClass $record): array
    {
        return [
            'id' => $record->id,
            'tenant_id' => $record->tenant_id,
            'idempotency_key' => $record->idempotency_key,
            'status' => $record->status,
            'payload_json' => $record->payload_json,
            'audit_checksum' => $record->audit_checksum,
            'created_at' => $record->created_at?->toIso8601String(),
            'updated_at' => $record->updated_at?->toIso8601String(),
        ];
    }
}
