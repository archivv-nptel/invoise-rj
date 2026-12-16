<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\AutomatedBankFeedReconciliationState;

class AutomatedBankFeedReconciliationStateRepository
{
    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $id): ?array
    {
        $model = AutomatedBankFeedReconciliationState::query()->find($id);

        return $model instanceof AutomatedBankFeedReconciliationState ? $this->toRecord($model) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByIdForTenant(string $tenantId, string $id): ?array
    {
        $model = AutomatedBankFeedReconciliationState::query()
            ->where('tenant_id', $tenantId)
            ->where('id', $id)
            ->first();

        return $model instanceof AutomatedBankFeedReconciliationState ? $this->toRecord($model) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findByIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        $model = AutomatedBankFeedReconciliationState::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        return $model instanceof AutomatedBankFeedReconciliationState ? $this->toRecord($model) : null;
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function save(array $record): array
    {
        $payload = $record['payload_json'] ?? [];
        $payloadJson = is_string($payload)
            ? $payload
            : (json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?: '{}');

        $model = AutomatedBankFeedReconciliationState::query()->updateOrCreate(
            ['id' => (string) $record['id']],
            [
                'tenant_id' => (string) $record['tenant_id'],
                'idempotency_key' => (string) $record['idempotency_key'],
                'status' => (string) $record['status'],
                'payload_json' => $payloadJson,
                'audit_checksum' => (string) $record['audit_checksum'],
            ]
        );

        return $this->toRecord($model);
    }

    /**
     * @return array<string, mixed>
     */
    private function toRecord(AutomatedBankFeedReconciliationState $model): array
    {
        $decoded = json_decode((string) $model->payload_json, true);

        return [
            'id' => (string) $model->id,
            'table' => 'invoise_rj_core_f07_state_f07',
            'tenant_id' => (string) $model->tenant_id,
            'idempotency_key' => (string) $model->idempotency_key,
            'status' => (string) $model->status,
            'payload_json' => is_array($decoded) ? $decoded : [],
            'audit_checksum' => (string) $model->audit_checksum,
            'created_at' => $model->created_at !== null ? $model->created_at->toIso8601String() : gmdate('c'),
            'updated_at' => $model->updated_at !== null ? $model->updated_at->toIso8601String() : gmdate('c'),
        ];
    }
}
