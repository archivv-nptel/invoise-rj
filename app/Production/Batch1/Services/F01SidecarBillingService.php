<?php

declare(strict_types=1);

namespace App\Production\Batch1\Services;

use App\Production\Batch1\Repositories\F01SidecarBillingRepository;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F01: TS Billing & Metering Sidecar API — Production Execution Kernel.
 *
 * Implements:
 *  - Bounded-complexity AST/DAG billing pipeline validation (Kahn's topological sort -> 400 on cycle)
 *  - Deterministic state-machine compilation & metered usage rating
 *  - Live SQL persistence with Idempotency-Key deduplication & optimistic locking (409)
 *  - HMAC-SHA256 audit checksum & CloudEvents 1.0 structured envelope
 *  - Per-tenant degraded-mode deterministic fallback ([SES-2]) & SSE progress frame builder
 */
final class F01SidecarBillingService
{
    public const EVENT_TYPE = 'com.meridian.r20.ts_billing_metering_sidecar_api.v1';
    public const SOURCE = '/api/v2/invoise_rj/ts-billing-metering-sidecar-api';

    public function __construct(
        private readonly F01SidecarBillingRepository $repository,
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

        $validated = $this->validateAndCompile($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->computeMeteringResult($validated, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f01_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'completed_degraded' : 'completed',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['meter_events'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'total_amount_cents' => $computed['total_amount_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Billing sidecar execution record not found.');
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $validated = $this->validateAndCompile($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->computeMeteringResult($validated, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'version' => $expectedVersion + 1,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $degraded ? 'completed_degraded' : 'completed',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );
    }

    public function delete(AuthenticatedPrincipal $principal, string $id): void
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Billing sidecar execution record not found.');
        }
    }

    public function consumedQuota(AuthenticatedPrincipal $principal): int
    {
        return $this->repository->getConsumedQuotaUnits($principal->tenantId);
    }

    /**
     * Generates deterministic SSE (text/event-stream) frames for async progress streaming (FR02).
     *
     * @return array<int, string>
     */
    public function buildSseFrames(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->get($principal, $id);
        $steps = [
            ['stage' => 'validated', 'progress' => 25, 'record_id' => $record['id']],
            ['stage' => 'dag_compiled', 'progress' => 60, 'execution_order' => $record['result']['execution_order'] ?? []],
            ['stage' => $record['status'], 'progress' => 100, 'audit_checksum' => $record['audit_checksum']],
        ];

        $frames = [];
        foreach ($steps as $idx => $step) {
            $frames[] = sprintf(
                "id: %s-%d\nevent: billing.progress\ndata: %s\n\n",
                $record['id'],
                $idx + 1,
                json_encode($step, JSON_THROW_ON_ERROR)
            );
        }

        return $frames;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   customer_id: string,
     *   currency: string,
     *   meter_events: array<int, array{metric: string, quantity: float, unit_price_cents: int}>,
     *   pipeline_dag: array<string, array<int, string>>,
     *   execution_order: array<int, string>
     * }
     */
    private function validateAndCompile(array $payload): array
    {
        $customerId = $payload['customer_id'] ?? null;
        if (! is_string($customerId) || trim($customerId) === '') {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'customer_id is required.');
        }

        $currency = strtoupper(is_string($payload['currency'] ?? null) ? trim($payload['currency']) : 'USD');
        if (preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'currency must be a 3-letter ISO-4217 code.');
        }

        $rawEvents = $payload['meter_events'] ?? null;
        if (! is_array($rawEvents) || $rawEvents === [] || count($rawEvents) > 500) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'meter_events must contain between 1 and 500 items.');
        }

        $meterEvents = [];
        foreach ($rawEvents as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', "meter_events[{$idx}] must be an object.");
            }
            $metric = $item['metric'] ?? null;
            $qty = $item['quantity'] ?? null;
            $unitPrice = $item['unit_price_cents'] ?? null;
            if (! is_string($metric) || trim($metric) === '' || ! is_numeric($qty) || (float) $qty < 0 || ! is_int($unitPrice) || $unitPrice < 0) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', "meter_events[{$idx}] requires non-empty metric, non-negative quantity, and integer unit_price_cents.");
            }
            $meterEvents[] = [
                'metric' => trim($metric),
                'quantity' => (float) $qty,
                'unit_price_cents' => $unitPrice,
            ];
        }

        $rawDag = $payload['pipeline_dag'] ?? ['ingest' => ['rate'], 'rate' => ['seal'], 'seal' => []];
        if (! is_array($rawDag) || count($rawDag) > 64) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'pipeline_dag must be an object with at most 64 nodes.');
        }

        /** @var array<string, array<int, string>> $dag */
        $dag = [];
        foreach ($rawDag as $node => $edges) {
            if (! is_string($node) || ! is_array($edges)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'Invalid pipeline_dag structure.');
            }
            $dag[$node] = array_values(array_map(static fn (mixed $e): string => (string) $e, $edges));
        }

        // Bounded-complexity DAG cycle detection via Kahn's algorithm (400 on cycle)
        $order = TenantResilienceGuard::validateAcyclicDag($dag);

        return [
            'customer_id' => trim($customerId),
            'currency' => $currency,
            'meter_events' => $meterEvents,
            'pipeline_dag' => $dag,
            'execution_order' => $order,
        ];
    }

    /**
     * @param  array{
     *   customer_id: string,
     *   currency: string,
     *   meter_events: array<int, array{metric: string, quantity: float, unit_price_cents: int}>,
     *   pipeline_dag: array<string, array<int, string>>,
     *   execution_order: array<int, string>
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeMeteringResult(array $validated, bool $degraded): array
    {
        $totalCents = 0;
        $lineTotals = [];
        foreach ($validated['meter_events'] as $evt) {
            $subtotal = (int) round($evt['quantity'] * $evt['unit_price_cents']);
            $totalCents += $subtotal;
            $lineTotals[] = [
                'metric' => $evt['metric'],
                'quantity' => $evt['quantity'],
                'unit_price_cents' => $evt['unit_price_cents'],
                'subtotal_cents' => $subtotal,
            ];
        }

        return [
            'customer_id' => $validated['customer_id'],
            'currency' => $validated['currency'],
            'line_totals' => $lineTotals,
            'total_amount_cents' => $totalCents,
            'execution_order' => $validated['execution_order'],
            'execution_mode' => $degraded ? 'deterministic_local_fallback' : 'sidecar_kernel_v1',
            'degraded_fallback_used' => $degraded,
        ];
    }
}
