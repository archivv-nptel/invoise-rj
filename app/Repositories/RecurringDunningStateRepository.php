<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\RecurringDunningState;
use Core\Recurring\DomainException;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;

class RecurringDunningStateRepository
{
    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?RecurringDunningState
    {
        /** @var RecurringDunningState|null $state */
        $state = RecurringDunningState::query()
            ->forTenant($tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        return $state;
    }

    public function findByExecutionId(string $executionId): ?RecurringDunningState
    {
        /** @var RecurringDunningState|null $state */
        $state = RecurringDunningState::query()
            ->where('execution_id', $executionId)
            ->first();

        return $state;
    }

    public function findByTenantAndExecutionId(string $tenantId, string $executionId): ?RecurringDunningState
    {
        /** @var RecurringDunningState|null $state */
        $state = RecurringDunningState::query()
            ->forTenant($tenantId)
            ->where('execution_id', $executionId)
            ->first();

        return $state;
    }

    /**
     * Atomically create a recurring dunning state record or resolve an idempotency replay/conflict.
     *
     * @param array<string, mixed> $attributes
     * @return array{state: RecurringDunningState, replayed: bool, conflict: bool}
     */
    public function atomicIdempotentCreate(array $attributes): array
    {
        $tenantId = (string) ($attributes['tenant_id'] ?? '');
        $idempotencyKey = (string) ($attributes['idempotency_key'] ?? '');
        $requestFingerprint = (string) ($attributes['request_fingerprint'] ?? '');

        $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        if ($existing !== null) {
            $samePayload = hash_equals($existing->request_fingerprint, $requestFingerprint);

            return [
                'state' => $existing,
                'replayed' => $samePayload,
                'conflict' => !$samePayload,
            ];
        }

        try {
            /** @var RecurringDunningState $created */
            $created = RecurringDunningState::query()->create($attributes);

            return [
                'state' => $created,
                'replayed' => false,
                'conflict' => false,
            ];
        } catch (QueryException $exception) {
            if (!$this->isUniqueConstraintViolation($exception)) {
                throw $exception;
            }

            $raced = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
            if ($raced === null) {
                throw $exception;
            }

            $samePayload = hash_equals($raced->request_fingerprint, $requestFingerprint);

            return [
                'state' => $raced,
                'replayed' => $samePayload,
                'conflict' => !$samePayload,
            ];
        }
    }

    /**
     * Atomically apply a state transition guarded by row locking and optimistic concurrency version check.
     *
     * @param array<string, mixed> $updates
     * @throws DomainException
     */
    public function atomicTransition(
        string $tenantId,
        string $executionId,
        int $expectedVersion,
        array $updates
    ): RecurringDunningState {
        /** @var RecurringDunningState $updated */
        $updated = DB::transaction(static function () use ($tenantId, $executionId, $expectedVersion, $updates): RecurringDunningState {
            /** @var RecurringDunningState|null $locked */
            $locked = RecurringDunningState::query()
                ->forTenant($tenantId)
                ->where('execution_id', $executionId)
                ->lockForUpdate()
                ->first();

            if ($locked === null) {
                throw new DomainException(
                    'Recurring dunning execution not found.',
                    'NOT_FOUND',
                    404,
                    [
                        'tenant_id' => $tenantId,
                        'execution_id' => $executionId,
                    ],
                    false
                );
            }

            if ($locked->version !== $expectedVersion) {
                throw new DomainException(
                    'Optimistic lock conflict while transitioning recurring dunning state.',
                    'OPTIMISTIC_LOCK_CONFLICT',
                    409,
                    [
                        'execution_id' => $executionId,
                        'expected_version' => $expectedVersion,
                        'actual_version' => $locked->version,
                    ],
                    true
                );
            }

            $nextVersion = $expectedVersion + 1;
            $payload = array_merge($updates, [
                'version' => $nextVersion,
                'updated_at' => now(),
            ]);

            $affected = RecurringDunningState::query()
                ->forTenant($tenantId)
                ->where('execution_id', $executionId)
                ->where('version', $expectedVersion)
                ->update($payload);

            if ($affected !== 1) {
                throw new DomainException(
                    'Optimistic lock conflict while transitioning recurring dunning state.',
                    'OPTIMISTIC_LOCK_CONFLICT',
                    409,
                    [
                        'execution_id' => $executionId,
                        'expected_version' => $expectedVersion,
                    ],
                    true
                );
            }

            /** @var RecurringDunningState $fresh */
            $fresh = RecurringDunningState::query()
                ->forTenant($tenantId)
                ->where('execution_id', $executionId)
                ->firstOrFail();

            return $fresh;
        });

        return $updated;
    }

    private function isUniqueConstraintViolation(QueryException $exception): bool
    {
        $sqlState = (string) ($exception->errorInfo[0] ?? $exception->getCode());
        if (in_array($sqlState, ['23000', '23505', '19'], true)) {
            return true;
        }

        $message = strtolower($exception->getMessage());

        return str_contains($message, 'unique')
            || str_contains($message, 'duplicate entry')
            || str_contains($message, 'constraint failed');
    }
}
