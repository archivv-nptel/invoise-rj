<?php

declare(strict_types=1);

namespace App\Repositories;

use Api\Mcp\DomainException;
use App\Models\McpToolInvocationF12;

final class McpToolInvocationF12Repository
{
    /**
     * @return ?array<string, mixed>
     */
    public function findById(string $id): ?array
    {
        $model = McpToolInvocationF12::query()->where('id', $id)->first();

        return $model !== null ? $this->toRecord($model) : null;
    }

    /**
     * @return ?array<string, mixed>
     */
    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        $model = McpToolInvocationF12::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        return $model !== null ? $this->toRecord($model) : null;
    }

    public function latestAuditChecksum(string $tenantId): ?string
    {
        $value = McpToolInvocationF12::query()
            ->where('tenant_id', $tenantId)
            ->orderByDesc('created_at')
            ->orderByDesc('id')
            ->value('audit_checksum');

        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * @param array{
     *     id: string,
     *     tenant_id: string,
     *     idempotency_key: string,
     *     status: string,
     *     payload: array<string, mixed>,
     *     audit_checksum: string
     * } $attributes
     * @return array<string, mixed>
     */
    public function create(array $attributes): array
    {
        $encoded = json_encode($attributes['payload'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($encoded === false) {
            throw DomainException::badRequest('PAYLOAD_ENCODE_FAILED', 'Unable to encode invocation payload.');
        }

        $model = new McpToolInvocationF12();
        $model->id = $attributes['id'];
        $model->tenant_id = $attributes['tenant_id'];
        $model->idempotency_key = $attributes['idempotency_key'];
        $model->status = $attributes['status'];
        $model->payload_json = $encoded;
        $model->audit_checksum = $attributes['audit_checksum'];
        $model->save();

        return $this->toRecord($model);
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function updateState(
        string $id,
        string $status,
        array $payload,
        string $auditChecksum
    ): array {
        $model = McpToolInvocationF12::query()->where('id', $id)->first();
        if ($model === null) {
            throw DomainException::notFound(
                'INVOCATION_NOT_FOUND',
                sprintf('MCP tool invocation "%s" was not found.', $id)
            );
        }

        $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($encoded === false) {
            throw DomainException::badRequest('PAYLOAD_ENCODE_FAILED', 'Unable to encode updated invocation payload.');
        }

        $model->status = $status;
        $model->payload_json = $encoded;
        $model->audit_checksum = $auditChecksum;
        $model->save();

        return $this->toRecord($model);
    }

    /**
     * @return array<string, mixed>
     */
    private function toRecord(McpToolInvocationF12 $model): array
    {
        return [
            'id' => $model->id,
            'tenant_id' => $model->tenant_id,
            'idempotency_key' => $model->idempotency_key,
            'status' => $model->status,
            'payload' => $model->decodedPayload(),
            'audit_checksum' => $model->audit_checksum,
        ];
    }
}
