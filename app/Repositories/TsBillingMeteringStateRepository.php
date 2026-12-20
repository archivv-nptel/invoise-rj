<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\TsBillingMeteringState;
use Core\Ts\DomainException;
use Core\Ts\TsBillingMeteringSidecarApiSchema;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;

/**
 * Atomic persistence repository for TS Billing & Metering state records.
 */
class TsBillingMeteringStateRepository
{
    private TsBillingMeteringSidecarApiSchema $schema;

    public function __construct(?TsBillingMeteringSidecarApiSchema $schema = null)
    {
        $this->schema = $schema ?? new TsBillingMeteringSidecarApiSchema();
    }

    public function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?TsBillingMeteringState
    {
        return TsBillingMeteringState::query()
            ->where('tenant_id', $tenantId)
            ->where('idempotency_key', $idempotencyKey)
            ->first();
    }

    public function findByTenantAndExecutionId(string $tenantId, string $executionId): ?TsBillingMeteringState
    {
        return TsBillingMeteringState::query()
            ->where('tenant_id', $tenantId)
            ->where('execution_id', $executionId)
            ->first();
    }

    public function findByExecutionId(string $executionId): ?TsBillingMeteringState
    {
        return TsBillingMeteringState::query()
            ->where('execution_id', $executionId)
            ->first();
    }

    /**
     * Atomically creates a state record or resolves an idempotent replay/conflict.
     *
     * @param array<string, mixed> $attributes
     * @return array{state: TsBillingMeteringState, replayed: bool, conflict: bool}
     */
    public function atomicIdempotentCreate(array $attributes): array
    {
        $tenantId = (string) ($attributes['tenant_id'] ?? '');
        $idempotencyKey = (string) ($attributes['idempotency_key'] ?? '');
        $fingerprint = (string) ($attributes['request_fingerprint'] ?? '');

        return DB::transaction(function () use ($attributes, $tenantId, $idempotencyKey, $fingerprint): array {
            $existing = TsBillingMeteringState::query()
                ->where('tenant_id', $tenantId)
                ->where('idempotency_key', $idempotencyKey)
                ->first();

            if ($existing !== null) {
                $matches = hash_equals($existing->request_fingerprint, $fingerprint);

                return [
                    'state' => $existing,
                    'replayed' => $matches,
                    'conflict' => !$matches,
                ];
            }

            try {
                /** @var TsBillingMeteringState $created */
                $created = TsBillingMeteringState::query()->create($attributes);

                return [
                    'state' => $created,
                    'replayed' => false,
                    'conflict' => false,
                ];
            } catch (QueryException $exception) {
                if (!$this->isUniqueConstraintViolation($exception)) {
                    throw $exception;
                }

                $raced = TsBillingMeteringState::query()
                    ->where('tenant_id', $tenantId)
                    ->where('idempotency_key', $idempotencyKey)
                    ->first();

                if ($raced === null) {
                    throw $exception;
                }

                $matches = hash_equals($raced->request_fingerprint, $fingerprint);

                return [
                    'state' => $raced,
                    'replayed' => $matches,
                    'conflict' => !$matches,
                ];
            }
        });
    }

    /**
     * Atomically transitions state using optimistic concurrency control on `version`.
     *
     * @param array<string, mixed> $nextPayload
     * @throws DomainException
     */
    public function atomicTransition(
        TsBillingMeteringState $state,
        string $nextStatus,
        array $nextPayload,
        string $nextChecksum,
        ?string $correlationId = null,
        bool $degradedFallback = false
    ): TsBillingMeteringState {
        return DB::transaction(function () use (
            $state,
            $nextStatus,
            $nextPayload,
            $nextChecksum,
            $correlationId,
            $degradedFallback
        ): TsBillingMeteringState {
            $encodedPayload = $this->schema->canonicalJson($nextPayload);
            $expectedVersion = (int) $state->version;

            $updatedRows = TsBillingMeteringState::query()
                ->where('id', $state->id)
                ->where('tenant_id', $state->tenant_id)
                ->where('version', $expectedVersion)
                ->update([
                    'status' => $nextStatus,
                    'payload_json' => $encodedPayload,
                    'previous_checksum' => $state->audit_checksum,
                    'audit_checksum' => $nextChecksum,
                    'version' => $expectedVersion + 1,
                    'correlation_id' => $correlationId ?? $state->correlation_id,
                    'degraded_fallback_used' => $degradedFallback,
                    'updated_at' => now(),
                ]);

            if ($updatedRows === 0) {
                throw new DomainException(
                    'State transition rejected due to concurrent modification.',
                    'OPTIMISTIC_LOCK_CONFLICT',
                    409,
                    [
                        'execution_id' => $state->execution_id,
                        'expected_version' => $expectedVersion,
                    ],
                    true
                );
            }

            /** @var TsBillingMeteringState $refreshed */
            $refreshed = TsBillingMeteringState::query()
                ->where('id', $state->id)
                ->where('tenant_id', $state->tenant_id)
                ->firstOrFail();

            return $refreshed;
        });
    }

    private function isUniqueConstraintViolation(QueryException $exception): bool
    {
        $sqlState = (string) ($exception->errorInfo[0] ?? $exception->getCode());
        if (in_array($sqlState, ['23000', '23505'], true)) {
            return true;
        }

        $message = strtolower($exception->getMessage());

        return str_contains($message, 'unique constraint')
            || str_contains($message, 'duplicate entry')
            || str_contains($message, 'duplicate key');
    }
}
