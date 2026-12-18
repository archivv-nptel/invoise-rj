<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\CiQualitySnapshotF15;

final class CiQualitySnapshotF15Repository
{
    public function findById(string $id): ?CiQualitySnapshotF15
    {
        return CiQualitySnapshotF15::query()
            ->where('id', $id)
            ->first();
    }

    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?CiQualitySnapshotF15
    {
        return CiQualitySnapshotF15::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();
    }

    public function latestChecksumForTenant(string $tenantId): ?string
    {
        $checksum = CiQualitySnapshotF15::query()
            ->where('tenant_id', $tenantId)
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->value('audit_checksum');

        return is_string($checksum) && $checksum !== '' ? $checksum : null;
    }

    /**
     * @param array{id: string, tenant_id: string, idempotency_key: string, status: string, payload_json: string, audit_checksum: string} $attributes
     */
    public function create(array $attributes): CiQualitySnapshotF15
    {
        return CiQualitySnapshotF15::query()->create($attributes);
    }
}
