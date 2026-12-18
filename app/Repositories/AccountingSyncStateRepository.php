<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\AccountingSyncState;

class AccountingSyncStateRepository
{
    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        /** @var AccountingSyncState|null $model */
        $model = AccountingSyncState::query()->where('id', $id)->first();

        return $model !== null ? $this->toRecordArray($model) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        /** @var AccountingSyncState|null $model */
        $model = AccountingSyncState::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        return $model !== null ? $this->toRecordArray($model) : null;
    }

    /**
     * @param array{
     *     id: string,
     *     tenant_id: string,
     *     idempotency_key: string,
     *     status: string,
     *     payload_json: string,
     *     audit_checksum: string
     * } $attributes
     *
     * @return array<string, mixed>
     */
    public function create(array $attributes): array
    {
        $model = new AccountingSyncState();
        $model->fill($attributes);
        $model->save();

        return $this->toRecordArray($model);
    }

    /**
     * @return array<string, mixed>
     */
    public function updateState(string $id, string $status, string $payloadJson, string $auditChecksum): array
    {
        /** @var AccountingSyncState $model */
        $model = AccountingSyncState::query()->where('id', $id)->firstOrFail();
        $model->status = $status;
        $model->payload_json = $payloadJson;
        $model->audit_checksum = $auditChecksum;
        $model->save();

        return $this->toRecordArray($model);
    }

    /**
     * @return array<string, mixed>
     */
    private function toRecordArray(AccountingSyncState $model): array
    {
        $decoded = json_decode($model->payload_json, true);

        return [
            'id' => $model->id,
            'tenant_id' => $model->tenant_id,
            'idempotency_key' => $model->idempotency_key,
            'status' => $model->status,
            'payload_json' => $model->payload_json,
            'payload' => is_array($decoded) ? $decoded : [],
            'audit_checksum' => $model->audit_checksum,
            'created_at' => $model->created_at?->toIso8601String(),
            'updated_at' => $model->updated_at?->toIso8601String(),
        ];
    }
}
