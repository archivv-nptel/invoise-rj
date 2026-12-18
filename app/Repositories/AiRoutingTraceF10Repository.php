<?php

declare(strict_types=1);

namespace App\Repositories;

use Ai\Router\DomainException;
use App\Models\AiRoutingTraceF10;
use JsonException;

final class AiRoutingTraceF10Repository
{
    /**
     * @param array<string, mixed> $payload
     */
    public function createTrace(
        string $id,
        string $tenantId,
        string $idempotencyKey,
        string $status,
        array $payload,
        string $auditChecksum
    ): AiRoutingTraceF10 {
        try {
            $encoded = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException $e) {
            throw new DomainException(
                'Failed to encode routing trace payload.',
                'TRACE_ENCODING_ERROR',
                500,
                ['reason' => $e->getMessage()],
                $e
            );
        }

        $record = new AiRoutingTraceF10();
        $record->id = $id;
        $record->tenant_id = $tenantId;
        $record->idempotency_key = $idempotencyKey;
        $record->status = $status;
        $record->payload_json = $encoded;
        $record->audit_checksum = $auditChecksum;
        $record->save();

        return $record;
    }

    /**
     * @return array{id: string, tenant_id: string, idempotency_key: string, status: string, payload: array<string, mixed>, audit_checksum: string}|null
     */
    public function findById(string $id): ?array
    {
        $record = AiRoutingTraceF10::query()->where('id', $id)->first();
        if (!$record instanceof AiRoutingTraceF10) {
            return null;
        }

        return $this->hydrateRecord($record);
    }

    /**
     * @return array{id: string, tenant_id: string, idempotency_key: string, status: string, payload: array<string, mixed>, audit_checksum: string}|null
     */
    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        $record = AiRoutingTraceF10::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        if (!$record instanceof AiRoutingTraceF10) {
            return null;
        }

        return $this->hydrateRecord($record);
    }

    public function findLatestChecksumForTenant(string $tenantId): ?string
    {
        $checksum = AiRoutingTraceF10::query()
            ->where('tenant_id', $tenantId)
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->value('audit_checksum');

        return is_string($checksum) && $checksum !== '' ? $checksum : null;
    }

    /**
     * @return array{id: string, tenant_id: string, idempotency_key: string, status: string, payload: array<string, mixed>, audit_checksum: string}
     */
    private function hydrateRecord(AiRoutingTraceF10 $record): array
    {
        $decoded = json_decode($record->payload_json, true);
        /** @var array<string, mixed> $payload */
        $payload = is_array($decoded) ? $decoded : [];

        return [
            'id' => $record->id,
            'tenant_id' => $record->tenant_id,
            'idempotency_key' => $record->idempotency_key,
            'status' => $record->status,
            'payload' => $payload,
            'audit_checksum' => $record->audit_checksum,
        ];
    }
}
