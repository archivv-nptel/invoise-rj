<?php

declare(strict_types=1);

namespace App\Production\Batch12\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Repositories\F58UsageBackfillDedupRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F58: Late-Arriving Usage Backfill & Dedup Engine — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Out-of-order usage batch validation (subscription_id, billing window, period_closed, ISO currency, events)
 *  - Exactly-once deduplication by event_idempotency_key (first-seen wins) + chronological sort by occurred_at
 *  - Post-close immutable adjustment/credit memo issuance when period_closed === true
 *  - [SES-2] deterministic fallback when tenant degrades: quarantines deduped events without billing mutation
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F58UsageBackfillDedupService
{
    public const EVENT_TYPE = 'com.meridian.r20.late_arriving_usage_backfill_dedup_engine.v1';
    public const SOURCE = '/api/v2/invoise_rj/usage-backfill-dedup';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/late-arriving-usage-backfill-dedup-engine';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F58UsageBackfillDedupRepository $repository,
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
        $computed = $this->computeBackfillResult($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f58_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['backfill_status'],
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: 1,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'subscription_id' => $validated['subscription_id'],
                'unique_event_count' => $computed['unique_event_count'],
                'dedup_dropped_count' => $computed['dedup_dropped_count'],
                'total_units' => $computed['total_units'],
                'billable_cents' => $computed['billable_cents'],
                'adjustment_memo_issued' => $computed['adjustment_memo_issued'],
                'degraded_fallback_used' => $degraded,
                'replay_audit_sha256' => $computed['replay_audit_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage backfill dedup record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage backfill dedup record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeBackfillResult($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['backfill_status'],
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
                'replay_audit_sha256' => $computed['replay_audit_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage backfill dedup record not found.', retryable: false);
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
     *   subscription_id: string,
     *   billing_period_start: int,
     *   billing_period_end: int,
     *   period_closed: bool,
     *   currency: string,
     *   events: list<array{
     *     event_idempotency_key: string,
     *     occurred_at: int,
     *     units: int,
     *     unit_price_cents: int
     *   }>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $subscriptionId = trim((string) ($payload['subscription_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if ($subscriptionId === '' || ! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(
                400,
                'INVALID_BACKFILL_PAYLOAD',
                'subscription_id and 3-letter ISO currency are required.',
                retryable: false,
            );
        }

        if (! isset($payload['billing_period_start']) || ! is_numeric($payload['billing_period_start'])
            || ! isset($payload['billing_period_end']) || ! is_numeric($payload['billing_period_end'])) {
            throw new ProdFeatureException(
                400,
                'INVALID_BILLING_WINDOW',
                'billing_period_start and billing_period_end must be valid integer timestamps.',
                retryable: false,
            );
        }

        $periodStart = (int) $payload['billing_period_start'];
        $periodEnd = (int) $payload['billing_period_end'];
        if ($periodEnd <= $periodStart) {
            throw new ProdFeatureException(
                400,
                'INVALID_BILLING_WINDOW',
                'billing_period_end must be strictly greater than billing_period_start.',
                retryable: false,
            );
        }

        $periodClosed = (bool) ($payload['period_closed'] ?? false);

        $rawEvents = $payload['events'] ?? null;
        if (! is_array($rawEvents) || $rawEvents === []) {
            throw new ProdFeatureException(
                400,
                'INVALID_USAGE_EVENTS',
                'events must be a non-empty list of usage event objects.',
                retryable: false,
            );
        }

        $normalizedEvents = [];
        foreach ($rawEvents as $rawEvent) {
            if (! is_array($rawEvent)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_USAGE_EVENTS',
                    'Each usage event must be an object with event_idempotency_key, occurred_at, units, and unit_price_cents.',
                    retryable: false,
                );
            }

            $eventKey = trim((string) ($rawEvent['event_idempotency_key'] ?? ''));
            $occurredAt = isset($rawEvent['occurred_at']) && is_numeric($rawEvent['occurred_at']) ? (int) $rawEvent['occurred_at'] : null;
            $units = isset($rawEvent['units']) && is_numeric($rawEvent['units']) ? (int) $rawEvent['units'] : 0;
            $unitPriceCents = isset($rawEvent['unit_price_cents']) && is_numeric($rawEvent['unit_price_cents']) ? (int) $rawEvent['unit_price_cents'] : -1;

            if ($eventKey === '' || $occurredAt === null || $units <= 0 || $unitPriceCents < 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_USAGE_EVENTS',
                    'Each event requires non-empty event_idempotency_key, integer occurred_at, units > 0, and unit_price_cents >= 0.',
                    retryable: false,
                );
            }

            $normalizedEvents[] = [
                'event_idempotency_key' => $eventKey,
                'occurred_at' => $occurredAt,
                'units' => $units,
                'unit_price_cents' => $unitPriceCents,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'subscription_id' => $subscriptionId,
            'billing_period_start' => $periodStart,
            'billing_period_end' => $periodEnd,
            'period_closed' => $periodClosed,
            'currency' => $currency,
            'events' => $normalizedEvents,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   subscription_id: string,
     *   billing_period_start: int,
     *   billing_period_end: int,
     *   period_closed: bool,
     *   currency: string,
     *   events: list<array{
     *     event_idempotency_key: string,
     *     occurred_at: int,
     *     units: int,
     *     unit_price_cents: int
     *   }>
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeBackfillResult(array $validated, string $tenantId, bool $degraded): array
    {
        $seen = [];
        $uniqueEvents = [];
        $dedupDroppedCount = 0;

        foreach ($validated['events'] as $event) {
            $key = $event['event_idempotency_key'];
            if (isset($seen[$key])) {
                $dedupDroppedCount++;
                continue;
            }
            $seen[$key] = true;
            $uniqueEvents[] = $event;
        }

        usort(
            $uniqueEvents,
            static fn (array $a, array $b): int => $a['occurred_at'] <=> $b['occurred_at'],
        );

        $uniqueEventCount = count($uniqueEvents);
        $totalUnits = 0;
        $computedBillableCents = 0;
        foreach ($uniqueEvents as $event) {
            $totalUnits += $event['units'];
            $computedBillableCents += ($event['units'] * $event['unit_price_cents']);
        }

        $auditSeed = implode('|', [
            $tenantId,
            $validated['subscription_id'],
            (string) $validated['billing_period_start'],
            (string) $validated['billing_period_end'],
            $validated['period_closed'] ? 'closed' : 'open',
            $validated['currency'],
            (string) $uniqueEventCount,
            (string) $dedupDroppedCount,
            (string) $totalUnits,
            (string) $computedBillableCents,
            $degraded ? 'degraded_quarantine' : 'live',
            implode(',', array_column($uniqueEvents, 'event_idempotency_key')),
        ]);
        $replayAuditSha256 = hash('sha256', $auditSeed);

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'backfill_status' => 'degraded_quarantine_queue',
                'subscription_id' => $validated['subscription_id'],
                'billing_period_start' => $validated['billing_period_start'],
                'billing_period_end' => $validated['billing_period_end'],
                'period_closed' => $validated['period_closed'],
                'currency' => $validated['currency'],
                'unique_event_count' => $uniqueEventCount,
                'dedup_dropped_count' => $dedupDroppedCount,
                'total_units' => $totalUnits,
                'billable_cents' => 0,
                'billing_mutated' => false,
                'adjustment_memo_issued' => false,
                'adjustment_memo_sha256' => null,
                'quarantined_events' => $uniqueEvents,
                'deduped_events' => $uniqueEvents,
                'replay_audit_sha256' => $replayAuditSha256,
            ];
        }

        $adjustmentMemoIssued = $validated['period_closed'];
        $adjustmentMemoSha256 = $adjustmentMemoIssued
            ? hash('sha256', 'adjustment_memo|' . $replayAuditSha256)
            : null;
        $status = $adjustmentMemoIssued ? 'backfilled_credit_memo' : 'backfilled_exact_once';

        return [
            'contract_version' => $validated['contract_version'],
            'backfill_status' => $status,
            'subscription_id' => $validated['subscription_id'],
            'billing_period_start' => $validated['billing_period_start'],
            'billing_period_end' => $validated['billing_period_end'],
            'period_closed' => $validated['period_closed'],
            'currency' => $validated['currency'],
            'unique_event_count' => $uniqueEventCount,
            'dedup_dropped_count' => $dedupDroppedCount,
            'total_units' => $totalUnits,
            'billable_cents' => $computedBillableCents,
            'billing_mutated' => true,
            'adjustment_memo_issued' => $adjustmentMemoIssued,
            'adjustment_memo_sha256' => $adjustmentMemoSha256,
            'deduped_events' => $uniqueEvents,
            'replay_audit_sha256' => $replayAuditSha256,
        ];
    }
}
