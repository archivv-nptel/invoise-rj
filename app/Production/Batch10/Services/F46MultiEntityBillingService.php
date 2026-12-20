<?php

declare(strict_types=1);

namespace App\Production\Batch10\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Repositories\F46MultiEntityBillingRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F46: Multi-Entity & Consolidated Billing Tree — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Directed Acyclic Graph (DAG) parent/subsidiary hierarchy validator (DFS cycle detection -> 400 ENTITY_TREE_CYCLE)
 *  - Per-entity tax/VAT ID validation & locked FX conversion into parent base currency (integer-cent fx_rate_micros)
 *  - Bottom-up consolidated billing rollup across up to 50+ subsidiaries (< 2000ms SLA)
 *  - [SES-2] deterministic fallback when tenant degrades: parent-only draft rollup without subsidiary FX sweep
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F46MultiEntityBillingService
{
    public const EVENT_TYPE = 'com.meridian.r20.multi_entity_consolidated_billing_tree.v1';
    public const SOURCE = '/api/v2/invoise_rj/multi-entity-consolidated-billing-tree';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const SLA_CONSOLIDATION_MS = 2000;

    public function __construct(
        private readonly F46MultiEntityBillingRepository $repository,
        private readonly TenantResilienceGuard $resilience,
    ) {
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>, replayed: bool}
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        string $idempotencyKey,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            $secret = TenantResilienceGuard::resolveSigningSecret();
            $event = TenantResilienceGuard::buildCloudEvent(
                self::EVENT_TYPE,
                self::SOURCE,
                $principal->tenantId,
                (string) $existing['id'],
                ['replayed' => true, 'status' => $existing['status']],
                $secret,
            );

            return ['record' => $existing, 'event' => $event, 'replayed' => true];
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->consolidateTree($validated, $principal->tenantId, $degraded, $startedAt);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f46_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_parent_only' : 'consolidated',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['entities'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'root_entity_id' => $validated['root_entity_id'],
                'consolidated_total_cents' => $computed['consolidated_total_cents'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $record, 'event' => $event, 'replayed' => false];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        return $this->repository->listByTenant($principal->tenantId, $limit);
    }

    /**
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->repository->findById($principal->tenantId, $id);
        if ($record === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-entity billing tree record not found.', retryable: false);
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>}
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findById($principal->tenantId, $id);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-entity billing tree record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->consolidateTree($validated, $principal->tenantId, $degraded, $startedAt);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $degraded ? 'degraded_parent_only' : 'consolidated',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            [
                'status' => $updated['status'],
                'version' => $updated['version'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-entity billing tree record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   root_entity_id: string,
     *   base_currency: string,
     *   entities: list<array{entity_id: string, parent_entity_id: ?string, tax_id: string, currency: string, fx_rate_micros: int, amount_cents: int}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $rootEntityId = trim((string) ($payload['root_entity_id'] ?? ''));
        if ($rootEntityId === '') {
            throw new ProdFeatureException(400, 'INVALID_ROOT_ENTITY', 'root_entity_id is required.', retryable: false);
        }

        $baseCurrency = strtoupper(trim((string) ($payload['base_currency'] ?? '')));
        if (! preg_match('/^[A-Z]{3}$/', $baseCurrency)) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'base_currency must be a 3-letter ISO code.', retryable: false);
        }

        $rawEntities = $payload['entities'] ?? null;
        if (! is_array($rawEntities) || $rawEntities === []) {
            throw new ProdFeatureException(400, 'MISSING_ENTITIES', 'At least one entity is required.', retryable: false);
        }

        $entities = [];
        $byId = [];
        foreach ($rawEntities as $raw) {
            if (! is_array($raw)) {
                throw new ProdFeatureException(400, 'INVALID_ENTITY', 'Each entity must be an object.', retryable: false);
            }
            $entityId = trim((string) ($raw['entity_id'] ?? ''));
            $parentRaw = $raw['parent_entity_id'] ?? null;
            $parentId = ($parentRaw === null || trim((string) $parentRaw) === '') ? null : trim((string) $parentRaw);
            $taxId = trim((string) ($raw['tax_id'] ?? ''));
            $currency = strtoupper(trim((string) ($raw['currency'] ?? $baseCurrency)));
            $fxMicros = isset($raw['fx_rate_micros']) && is_numeric($raw['fx_rate_micros']) ? (int) $raw['fx_rate_micros'] : 0;
            $amountCents = isset($raw['amount_cents']) && is_numeric($raw['amount_cents']) ? (int) $raw['amount_cents'] : -1;

            if ($entityId === '' || $taxId === '' || ! preg_match('/^[A-Z]{3}$/', $currency) || $fxMicros <= 0 || $amountCents < 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_ENTITY',
                    'Each entity requires entity_id, tax_id, 3-letter currency, fx_rate_micros > 0, and amount_cents >= 0.',
                    retryable: false,
                );
            }
            if (isset($byId[$entityId])) {
                throw new ProdFeatureException(400, 'DUPLICATE_ENTITY_ID', "Duplicate entity_id: {$entityId}", retryable: false);
            }

            $item = [
                'entity_id' => $entityId,
                'parent_entity_id' => $parentId,
                'tax_id' => $taxId,
                'currency' => $currency,
                'fx_rate_micros' => $fxMicros,
                'amount_cents' => $amountCents,
            ];
            $entities[] = $item;
            $byId[$entityId] = $item;
        }

        if (! isset($byId[$rootEntityId])) {
            throw new ProdFeatureException(400, 'ROOT_ENTITY_NOT_FOUND', 'root_entity_id must exist in entities.', retryable: false);
        }

        // DAG cycle detection via parent-pointer walk (0=unvisited, 1=visiting, 2=visited)
        $state = [];
        foreach ($byId as $id => $_) {
            $cursor = $id;
            $path = [];
            while ($cursor !== null) {
                if (($state[$cursor] ?? 0) === 1 || isset($path[$cursor])) {
                    throw new ProdFeatureException(400, 'ENTITY_TREE_CYCLE', "Cycle detected in entity hierarchy involving {$cursor}.", retryable: false);
                }
                if (($state[$cursor] ?? 0) === 2) {
                    break;
                }
                $state[$cursor] = 1;
                $path[$cursor] = true;
                $parent = $byId[$cursor]['parent_entity_id'] ?? null;
                if ($parent !== null && ! isset($byId[$parent])) {
                    throw new ProdFeatureException(400, 'UNKNOWN_PARENT_ENTITY', "Unknown parent_entity_id: {$parent}", retryable: false);
                }
                $cursor = $parent;
            }
            foreach (array_keys($path) as $visitedId) {
                $state[$visitedId] = 2;
            }
        }

        return [
            'contract_version' => $contractVersion,
            'root_entity_id' => $rootEntityId,
            'base_currency' => $baseCurrency,
            'entities' => $entities,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   root_entity_id: string,
     *   base_currency: string,
     *   entities: list<array{entity_id: string, parent_entity_id: ?string, tax_id: string, currency: string, fx_rate_micros: int, amount_cents: int}>
     * }  $validated
     * @return array<string, mixed>
     */
    private function consolidateTree(
        array $validated,
        string $tenantId,
        bool $degraded,
        int $startedAt,
    ): array {
        $breakdown = [];
        $consolidatedTotalCents = 0;

        foreach ($validated['entities'] as $entity) {
            if ($degraded && $entity['entity_id'] !== $validated['root_entity_id']) {
                continue;
            }
            $baseCents = (int) round(($entity['amount_cents'] * $entity['fx_rate_micros']) / 1_000_000);
            $consolidatedTotalCents += $baseCents;
            $breakdown[] = [
                'entity_id' => $entity['entity_id'],
                'parent_entity_id' => $entity['parent_entity_id'],
                'tax_id' => $entity['tax_id'],
                'local_currency' => $entity['currency'],
                'local_amount_cents' => $entity['amount_cents'],
                'fx_rate_micros' => $entity['fx_rate_micros'],
                'base_amount_cents' => $baseCents,
            ];
        }

        $elapsedMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return [
            'contract_version' => $validated['contract_version'],
            'root_entity_id' => $validated['root_entity_id'],
            'base_currency' => $validated['base_currency'],
            'entity_count_consolidated' => count($breakdown),
            'consolidated_total_cents' => $consolidatedTotalCents,
            'fx_base_locked' => true,
            'entity_breakdown' => $breakdown,
            'consolidation_sha256' => hash('sha256', (string) json_encode([
                'tenant_id' => $tenantId,
                'root_entity_id' => $validated['root_entity_id'],
                'consolidated_total_cents' => $consolidatedTotalCents,
                'entity_breakdown' => $breakdown,
            ], JSON_UNESCAPED_SLASHES)),
            'sla' => [
                'target_ms' => self::SLA_CONSOLIDATION_MS,
                'measured_ms' => $elapsedMs,
                'sla_met' => $elapsedMs < self::SLA_CONSOLIDATION_MS,
            ],
        ];
    }
}
