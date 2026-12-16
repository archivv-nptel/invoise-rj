<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\ClientPaymentPortalState;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpKernel\Exception\HttpException;

class ClientPaymentPortalStateRepository
{
    public function findByExecutionId(string $executionId): ?ClientPaymentPortalState
    {
        /** @var ClientPaymentPortalState|null $state */
        $state = ClientPaymentPortalState::query()
            ->where('execution_id', $executionId)
            ->first();

        return $state;
    }

    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?ClientPaymentPortalState
    {
        /** @var ClientPaymentPortalState|null $state */
        $state = ClientPaymentPortalState::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();

        return $state;
    }

    /**
     * Atomically create a portal execution state or replay an existing idempotent record.
     *
     * @param array<string, mixed> $attributes
     * @return array{state: ClientPaymentPortalState, replayed: bool}
     *
     * @throws HttpException
     */
    public function atomicIdempotentCreate(array $attributes): array
    {
        $tenantId = (string) ($attributes['tenant_id'] ?? '');
        $idempotencyKey = (string) ($attributes['idempotency_key'] ?? '');
        $requestFingerprint = (string) ($attributes['request_fingerprint'] ?? '');

        $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        if ($existing !== null) {
            return $this->resolveExistingIdempotentRecord($existing, $requestFingerprint);
        }

        try {
            /** @var ClientPaymentPortalState $created */
            $created = DB::transaction(static function () use ($attributes): ClientPaymentPortalState {
                /** @var ClientPaymentPortalState $model */
                $model = ClientPaymentPortalState::query()->create($attributes);

                return $model;
            });

            return [
                'state' => $created,
                'replayed' => false,
            ];
        } catch (QueryException $exception) {
            if (! $this->isUniqueConstraintViolation($exception)) {
                throw $exception;
            }

            $concurrent = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
            if ($concurrent === null) {
                throw $exception;
            }

            return $this->resolveExistingIdempotentRecord($concurrent, $requestFingerprint);
        }
    }

    /**
     * Atomically transition a portal state using optimistic concurrency control.
     *
     * @param array<string, mixed> $updates
     *
     * @throws HttpException
     */
    public function atomicTransition(
        string $executionId,
        string $tenantId,
        int $expectedVersion,
        array $updates
    ): ClientPaymentPortalState {
        return DB::transaction(function () use ($executionId, $tenantId, $expectedVersion, $updates): ClientPaymentPortalState {
            $payload = array_merge($updates, [
                'version' => $expectedVersion + 1,
                'updated_at' => now(),
            ]);

            $affected = ClientPaymentPortalState::query()
                ->where('execution_id', $executionId)
                ->where('tenant_id', $tenantId)
                ->where('version', $expectedVersion)
                ->update($payload);

            if ($affected !== 1) {
                throw new HttpException(
                    409,
                    'Optimistic concurrency conflict: execution state version mismatch.'
                );
            }

            $updated = $this->findByExecutionId($executionId);
            if ($updated === null) {
                throw new HttpException(
                    409,
                    'Optimistic concurrency conflict: execution state no longer exists.'
                );
            }

            return $updated;
        });
    }

    /**
     * @return array{state: ClientPaymentPortalState, replayed: bool}
     *
     * @throws HttpException
     */
    private function resolveExistingIdempotentRecord(
        ClientPaymentPortalState $existing,
        string $requestFingerprint
    ): array {
        if (! hash_equals($existing->request_fingerprint, $requestFingerprint)) {
            throw new HttpException(
                409,
                'Idempotency key conflict: request payload fingerprint does not match existing execution.'
            );
        }

        return [
            'state' => $existing,
            'replayed' => true,
        ];
    }

    private function isUniqueConstraintViolation(QueryException $exception): bool
    {
        $sqlState = (string) ($exception->errorInfo[0] ?? $exception->getCode());
        $driverCode = (string) ($exception->errorInfo[1] ?? '');
        $message = strtolower($exception->getMessage());

        if (in_array($sqlState, ['23000', '23505'], true)) {
            return true;
        }

        if (in_array($driverCode, ['19', '1062'], true)) {
            return true;
        }

        return str_contains($message, 'unique constraint')
            || str_contains($message, 'duplicate entry')
            || str_contains($message, 'duplicate key');
    }
}
