<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\ReliabilityIncidentF09;

class ReliabilityIncidentF09Repository
{
    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        $model = ReliabilityIncidentF09::query()->find($id);
        if (!$model instanceof ReliabilityIncidentF09) {
            return null;
        }

        return $this->toRecordArray($model);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        $model = ReliabilityIncidentF09::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        if (!$model instanceof ReliabilityIncidentF09) {
            return null;
        }

        return $this->toRecordArray($model);
    }

    public function latestAuditChecksumForTenant(string $tenantId): ?string
    {
        $checksum = ReliabilityIncidentF09::query()
            ->where('tenant_id', $tenantId)
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->value('audit_checksum');

        return is_string($checksum) && $checksum !== '' ? $checksum : null;
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function save(array $record): array
    {
        $model = new ReliabilityIncidentF09();
        $model->id = (string) ($record['id'] ?? '');
        $model->tenant_id = (string) ($record['tenant_id'] ?? '');
        $model->idempotency_key = (string) ($record['idempotency_key'] ?? '');
        $model->status = (string) ($record['status'] ?? '');
        $model->payload_json = (string) ($record['payload_json'] ?? '{}');
        $model->audit_checksum = (string) ($record['audit_checksum'] ?? '');
        $model->save();

        return $this->toRecordArray($model);
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function updateStatus(string $id, string $status, array $payload): bool
    {
        $model = ReliabilityIncidentF09::query()->find($id);
        if (!$model instanceof ReliabilityIncidentF09) {
            return false;
        }

        $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($encoded)) {
            return false;
        }

        $model->status = $status;
        $model->payload_json = $encoded;

        return $model->save();
    }

    /**
     * @return array<string, mixed>
     */
    private function toRecordArray(ReliabilityIncidentF09 $model): array
    {
        return [
            'id' => $model->id,
            'tenant_id' => $model->tenant_id,
            'idempotency_key' => $model->idempotency_key,
            'status' => $model->status,
            'payload_json' => $model->payload_json,
            'audit_checksum' => $model->audit_checksum,
        ];
    }
}
