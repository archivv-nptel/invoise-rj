<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\MultiCurrencyTaxState;
use Core\MultiCurrency\DomainException;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;

/**
 * Persistence repository for R20-F02 Multi-Currency & Automated Tax/GST state records.
 *
 * Enforces tenant isolation, atomic idempotent creation under concurrent races,
 * and optimistic concurrency locking on state transitions.
 */
class MultiCurrencyTaxStateRepository
{
    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?MultiCurrencyTaxState
    {
        return MultiCurrencyTaxState::query()
            ->forTenant($tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();
    }

    public function findByTenantAndExecutionId(string $tenantId, string $executionId): ?MultiCurrencyTaxState
    {
        return MultiCurrencyTaxState::query()
            ->forTenant($tenantId)
            ->where('execution_id', $executionId)
            ->first();
    }

    public function findByExecutionId(string $executionId): ?MultiCurrencyTaxState
    {
        return MultiCurrencyTaxState::query()
            ->where('execution_id', $executionId)
            ->first();
    }

    /**
     * Atomically create a state record or resolve an existing idempotency key race.
     *
     * @param array<string, mixed> $attributes
     * @return array{state: MultiCurrencyTaxState, replayed: bool, conflict: bool}
     */
    public function atomicIdempotentCreate(array $attributes): array
    {
        $tenantId = (string) ($attributes['tenant_id'] ?? '');
        $idempotencyKey = (string) ($attributes['idempotency_key'] ?? '');
        $requestFingerprint = (string) ($attributes['request_fingerprint'] ?? '');

        try {
            /** @var array{state: MultiCurrencyTaxState, replayed: bool, conflict: bool} $outcome */
            $outcome = DB::transaction(static function () use ($attributes, $tenantId, $idempotencyKey, $requestFingerprint): array {
                $existing = MultiCurrencyTaxState::query()
                    ->forTenant($tenantId)
                    ->where('idempotency_key', $idempotencyKey)
                    ->lockForUpdate()
                    ->first();

                if ($existing !== null) {
                    $matches = hash_equals((string) $existing->request_fingerprint, $requestFingerprint);

                    return [
                        'state' => $existing,
                        'replayed' => $matches,
                        'conflict' => !$matches,
                    ];
                }

                $created = MultiCurrencyTaxState::query()->create($attributes);

                return [
                    'state' => $created,
                    'replayed' => false,
                    'conflict' => false,
                ];
            });

            return $outcome;
        } catch (QueryException $e) {
            if (!$this->isUniqueConstraintViolation($e)) {
                throw $e;
            }

            $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
            if ($existing === null) {
                throw $e;
            }

            $matches = hash_equals((string) $existing->request_fingerprint, $requestFingerprint);

            return [
                'state' => $existing,
                'replayed' => $matches,
                'conflict' => !$matches,
            ];
        }
    }

    /**
     * Atomically transition a state record with optimistic concurrency control on version.
     *
     * @param array<string, mixed> $updates
     * @throws DomainException
     */
    public function atomicTransition(
        string $tenantId,
        string $executionId,
        int $expectedVersion,
        array $updates
    ): MultiCurrencyTaxState {
        /** @var MultiCurrencyTaxState $updated */
        $updated = DB::transaction(static function () use ($tenantId, $executionId, $expectedVersion, $updates): MultiCurrencyTaxState {
            $existing = MultiCurrencyTaxState::query()
                ->forTenant($tenantId)
                ->where('execution_id', $executionId)
                ->lockForUpdate()
                ->first();

            if ($existing === null) {
                throw new DomainException(
                    sprintf('Execution "%s" was not found for tenant.', $executionId),
                    'EXECUTION_NOT_FOUND',
                    404,
                    ['execution_id' => $executionId]
                );
            }

            if ((int) $existing->version !== $expectedVersion) {
                throw new DomainException(
                    'Optimistic lock conflict: execution state version changed concurrently.',
                    'OPTIMISTIC_LOCK_CONFLICT',
                    409,
                    [
                        'execution_id' => $executionId,
                        'expected_version' => $expectedVersion,
                        'actual_version' => (int) $existing->version,
                    ],
                    true
                );
            }

            $payload = array_merge($updates, [
                'version' => $expectedVersion + 1,
                'updated_at' => now(),
            ]);

            $affected = MultiCurrencyTaxState::query()
                ->forTenant($tenantId)
                ->where('execution_id', $executionId)
                ->where('version', $expectedVersion)
                ->update($payload);

            if ($affected !== 1) {
                throw new DomainException(
                    'Optimistic lock conflict: execution state version changed concurrently.',
                    'OPTIMISTIC_LOCK_CONFLICT',
                    409,
                    [
                        'execution_id' => $executionId,
                        'expected_version' => $expectedVersion,
                    ],
                    true
                );
            }

            $fresh = MultiCurrencyTaxState::query()
                ->forTenant($tenantId)
                ->where('execution_id', $executionId)
                ->first();

            if ($fresh === null) {
                throw new DomainException(
                    sprintf('Execution "%s" could not be reloaded after transition.', $executionId),
                    'EXECUTION_NOT_FOUND',
                    404,
                    ['execution_id' => $executionId]
                );
            }

            return $fresh;
        });

        return $updated;
    }

    private function isUniqueConstraintViolation(QueryException $exception): bool
    {
        $sqlState = (string) ($exception->errorInfo[0] ?? $exception->getCode());
        $driverCode = (int) ($exception->errorInfo[1] ?? 0);

        if (in_array($sqlState, ['23000', '23505'], true)) {
            return true;
        }

        if (in_array($driverCode, [19, 1062, 2067], true)) {
            return true;
        }

        $message = strtolower($exception->getMessage());

        return str_contains($message, 'unique constraint')
            || str_contains($message, 'duplicate entry')
            || str_contains($message, 'duplicate key');
    }
}
