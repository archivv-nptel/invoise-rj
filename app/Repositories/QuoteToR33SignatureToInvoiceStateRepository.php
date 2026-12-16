<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\QuoteToR33SignatureToInvoiceState;
use Core\QuoteToR33\DomainException;

class QuoteToR33SignatureToInvoiceStateRepository
{
    /**
     * @return array<string, mixed>|null
     */
    public function findByIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        $model = QuoteToR33SignatureToInvoiceState::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        return $model !== null ? $this->toRecordArray($model) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findById(string $tenantId, string $id): ?array
    {
        $model = QuoteToR33SignatureToInvoiceState::query()
            ->where('id', $id)
            ->first();

        if ($model === null) {
            return null;
        }

        if ((string) $model->tenant_id !== $tenantId) {
            throw DomainException::forbidden('Cross-tenant access denied for requested state record.', [
                'resource_id' => $id,
            ]);
        }

        return $this->toRecordArray($model);
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function save(array $record): array
    {
        $payloadJson = is_string($record['payload_json'] ?? null)
            ? $record['payload_json']
            : (string) json_encode($record['payload_json'] ?? [], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        $model = QuoteToR33SignatureToInvoiceState::query()->create([
            'id' => (string) $record['id'],
            'tenant_id' => (string) $record['tenant_id'],
            'idempotency_key' => (string) $record['idempotency_key'],
            'status' => (string) $record['status'],
            'payload_json' => $payloadJson,
            'audit_checksum' => (string) $record['audit_checksum'],
        ]);

        return $this->toRecordArray($model);
    }

    /**
     * @param array<string, mixed> $attributes
     * @return array<string, mixed>
     */
    public function update(string $id, array $attributes): array
    {
        $model = QuoteToR33SignatureToInvoiceState::query()->find($id);
        if ($model === null) {
            throw DomainException::notFound('State record not found for update.', ['id' => $id]);
        }

        $updateData = [];
        if (isset($attributes['status'])) {
            $updateData['status'] = (string) $attributes['status'];
        }
        if (array_key_exists('payload_json', $attributes)) {
            $updateData['payload_json'] = is_string($attributes['payload_json'])
                ? $attributes['payload_json']
                : (string) json_encode($attributes['payload_json'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }
        if (isset($attributes['audit_checksum'])) {
            $updateData['audit_checksum'] = (string) $attributes['audit_checksum'];
        }

        $model->fill($updateData);
        $model->save();

        return $this->toRecordArray($model);
    }

    /**
     * @return array<string, mixed>
     */
    private function toRecordArray(QuoteToR33SignatureToInvoiceState $model): array
    {
        $decoded = json_decode((string) $model->payload_json, true);

        return [
            'id' => (string) $model->id,
            'tenant_id' => (string) $model->tenant_id,
            'idempotency_key' => (string) $model->idempotency_key,
            'status' => (string) $model->status,
            'payload_json' => is_array($decoded) ? $decoded : [],
            'audit_checksum' => (string) $model->audit_checksum,
            'created_at' => $model->created_at?->toIso8601String(),
            'updated_at' => $model->updated_at?->toIso8601String(),
        ];
    }
}
