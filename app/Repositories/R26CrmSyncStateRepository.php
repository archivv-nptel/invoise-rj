<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\R26CrmSyncState;
use Illuminate\Database\QueryException;
use Symfony\Component\HttpKernel\Exception\HttpException;

final class R26CrmSyncStateRepository
{
    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?R26CrmSyncState
    {
        /** @var R26CrmSyncState|null $state */
        $state = R26CrmSyncState::query()
            ->forTenant($tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        return $state;
    }

    public function findByExecutionId(string $executionId): ?R26CrmSyncState
    {
        /** @var R26CrmSyncState|null $state */
        $state = R26CrmSyncState::query()
            ->where('execution_id', $executionId)
            ->first();

        return $state;
    }

    public function findByTenantAndExecutionId(string $tenantId, string $executionId): ?R26CrmSyncState
    {
        /** @var R26CrmSyncState|null $state */
        $state = R26CrmSyncState::query()
            ->forTenant($tenantId)
            ->where('execution_id', $executionId)
            ->first();

        return $state;
    }

    /**
     * @param array<string, mixed> $attributes
     * @return array{state: R26CrmSyncState, created: bool, replayed: bool, conflict: bool}
     */
    public function atomicIdempotentCreate(array $attributes): array
    {
        $tenantId = (string) ($attributes['tenant_id'] ?? '');
        $idempotencyKey = (string) ($attributes['idempotency_key'] ?? '');
        $fingerprint = (string) ($attributes['request_fingerprint'] ?? '');

        $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        if ($existing !== null) {
            return $this->resolveExistingOutcome($existing, $fingerprint);
        }

        try {
            /** @var R26CrmSyncState $created */
            $created = R26CrmSyncState::query()->create($attributes);

            return [
                'state' => $created,
                'created' => true,
                'replayed' => false,
                'conflict' => false,
            ];
        } catch (QueryException $exception) {
            if ($this->isUniqueConstraintViolation($exception)) {
                $raced = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
                if ($raced !== null) {
                    return $this->resolveExistingOutcome($raced, $fingerprint);
                }
            }

            throw $exception;
        }
    }

    /**
     * @param array<string, mixed> $updates
     */
    public function atomicTransition(
        string $tenantId,
        string $executionId,
        int $expectedVersion,
        array $updates
    ): R26CrmSyncState {
        $updatePayload = $updates;
        $updatePayload['version'] = $expectedVersion + 1;
        $updatePayload['updated_at'] = now();

        $affected = R26CrmSyncState::query()
            ->forTenant($tenantId)
            ->where('execution_id', $executionId)
            ->where('version', $expectedVersion)
            ->update($updatePayload);

        if ($affected !== 1) {
            throw new HttpException(409, 'OPTIMISTIC_LOCK_CONFLICT');
        }

        $fresh = $this->findByTenantAndExecutionId($tenantId, $executionId);
        if ($fresh === null) {
            throw new HttpException(409, 'OPTIMISTIC_LOCK_CONFLICT');
        }

        return $fresh;
    }

    /**
     * @return array{state: R26CrmSyncState, created: bool, replayed: bool, conflict: bool}
     */
    private function resolveExistingOutcome(R26CrmSyncState $existing, string $fingerprint): array
    {
        $matches = hash_equals($existing->request_fingerprint, $fingerprint);

        return [
            'state' => $existing,
            'created' => false,
            'replayed' => $matches,
            'conflict' => !$matches,
        ];
    }

    private function isUniqueConstraintViolation(QueryException $exception): bool
    {
        $sqlState = (string) ($exception->errorInfo[0] ?? $exception->getCode());
        if ($sqlState === '23000' || $sqlState === '23505') {
            return true;
        }

        $message = strtolower($exception->getMessage());

        return str_contains($message, 'unique constraint')
            || str_contains($message, 'duplicate entry')
            || str_contains($message, 'duplicate key');
    }
}
