<?php

declare(strict_types=1);

namespace App\Production\Batch1\Services;

use App\Production\Batch1\Repositories\F03RecurringDunningRepository;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * Production service for Feature R20-F03: Recurring Subscription & Usage Dunning.
 *
 * Guarantees:
 *  - Conflict-free delta reconciliation with Lamport/vector-clock total ordering
 *  - Deterministic snapshot compaction with HMAC-SHA256 digest verification
 *  - Non-short-circuiting dunning step evaluation across ALL eligible steps
 *  - Unconditional cooldown window enforcement even when the tenant is in degraded mode
 *  - CloudEvents 1.0 envelope, server-measured latency_ms, per-tenant circuit breaker & rate limiter
 *  - Real SQL persistence via F03RecurringDunningRepository with optimistic locking & immutable quota ledger
 */
final class F03RecurringDunningService
{
    public const FEATURE_ID = 'R20-F03';

    public const EVENT_TYPE = 'com.meridian.r20.recurring_subscription_usage_dunning.v1';

    public const EVENT_SOURCE = '/invoise/r20/f03/recurring-dunning';

    /** @var array<int, string> */
    private const ALLOWED_BILLING_CYCLES = ['monthly', 'quarterly', 'annual', 'usage_metered'];

    /** @var array<int, string> */
    private const ALLOWED_DELTA_OPERATIONS = ['charge', 'usage_meter', 'credit', 'payment_retry_success', 'fee'];

    /** @var array<int, string> */
    private const ALLOWED_DUNNING_CHANNELS = ['email', 'sms', 'webhook', 'card_retry', 'in_app'];

    public function __construct(
        private readonly F03RecurringDunningRepository $repository,
        private readonly TenantResilienceGuard $resilienceGuard,
        private readonly ?string $signingSecret = null,
    ) {
    }

    /**
     * Executes recurring subscription delta reconciliation and dunning step evaluation.
     * Returns 201 for a newly persisted execution or 200 on idempotent replay.
     *
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, idempotent_replay: bool, status_code: int}
     */
    public function execute(AuthenticatedPrincipal $principal, array $payload, string $idempotencyKey): array
    {
        $startedAt = hrtime(true);
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            return [
                'record' => $existing,
                'idempotent_replay' => true,
                'status_code' => 200,
            ];
        }

        $validated = $this->validatePayload($payload, requireCoreFields: true);
        $degraded = $this->resilienceGuard->isTenantDegraded($principal->tenantId);
        $signingSecret = $this->resolveSigningSecret();

        $recordId = 'f03_' . bin2hex(random_bytes(10));
        $computed = $this->computeDunningState($principal->tenantId, $recordId, $validated, $degraded, $signingSecret);
        $latencyMs = $this->measureLatencyMs($startedAt);

        $result = $computed['result'];
        $result['server_latency_ms'] = $latencyMs;

        $created = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_completed' : 'completed',
            payload: $validated,
            result: $result,
            auditChecksum: $computed['audit_checksum'],
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: $validated['quota_units'],
        );

        return [
            'record' => $created,
            'idempotent_replay' => false,
            'status_code' => 201,
        ];
    }

    /**
     * Lists active (non-deleted) recurring dunning records for the authenticated tenant.
     *
     * @return array<int, array<string, mixed>>
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        return $this->repository->listByTenant($principal->tenantId, $limit);
    }

    /**
     * Retrieves a single active recurring dunning record scoped to the authenticated tenant.
     *
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $record = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($record === null) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'Recurring dunning record not found.',
                retryable: false,
            );
        }

        return $record;
    }

    /**
     * Updates an active recurring dunning record with optimistic concurrency control.
     * Rejects stale expected_version with 409 VERSION_CONFLICT and soft-deleted records with 404.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    public function update(AuthenticatedPrincipal $principal, string $id, array $payload): array
    {
        $startedAt = hrtime(true);
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $expectedVersion = $payload['expected_version'] ?? null;
        if (! is_int($expectedVersion) || $expectedVersion < 1) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                'expected_version must be a positive integer for optimistic locking.',
                retryable: false,
            );
        }

        $existing = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($existing === null) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'Record not found or already deleted.',
                retryable: false,
            );
        }

        $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
        $mergedInput = array_merge($existingPayload, $payload);
        unset($mergedInput['expected_version']);

        $validated = $this->validatePayload($mergedInput, requireCoreFields: true);
        $degraded = $this->resilienceGuard->isTenantDegraded($principal->tenantId);
        $signingSecret = $this->resolveSigningSecret();

        $computed = $this->computeDunningState($principal->tenantId, $id, $validated, $degraded, $signingSecret);
        $latencyMs = $this->measureLatencyMs($startedAt);

        $result = $computed['result'];
        $result['server_latency_ms'] = $latencyMs;

        return $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $degraded ? 'degraded_completed' : 'completed',
            payload: $validated,
            result: $result,
            auditChecksum: $computed['audit_checksum'],
            latencyMs: $latencyMs,
        );
    }

    /**
     * Soft-deletes a record trace without refunding consumed quota in the immutable quota ledger.
     *
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'Recurring dunning record not found or already deleted.',
                retryable: false,
            );
        }

        return [
            'id' => $id,
            'status' => 'deleted',
            'quota_refunded' => false,
            'consumed_quota_units' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Validates and normalizes the incoming request payload.
     *
     * @param  array<string, mixed>  $payload
     * @return array{
     *     subscription_id: string,
     *     customer_id: string,
     *     billing_cycle: string,
     *     currency: string,
     *     current_time_epoch: int,
     *     overdue_seconds: int,
     *     base_balance_cents: int,
     *     snapshot_threshold: int,
     *     compact_snapshot: bool,
     *     quota_units: int,
     *     deltas: array<int, array{
     *         delta_id: string,
     *         node_id: string,
     *         lamport_ts: int,
     *         vector_clock: array<string, int>,
     *         operation: string,
     *         amount_cents: int,
     *         usage_units: int
     *     }>,
     *     dunning_steps: array<int, array{
     *         step_id: string,
     *         channel: string,
     *         delay_seconds: int,
     *         cooldown_seconds: int,
     *         last_attempt_at: ?int,
     *         attempt_count: int,
     *         max_attempts: int,
     *         overdue_seconds: ?int,
     *         requires_live_gateway: bool
     *     }>
     * }
     */
    private function validatePayload(array $payload, bool $requireCoreFields): array
    {
        $subscriptionId = $payload['subscription_id'] ?? null;
        if ($requireCoreFields && (! is_string($subscriptionId) || trim($subscriptionId) === '')) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'subscription_id must be a non-empty string.');
        }

        $customerId = $payload['customer_id'] ?? null;
        if ($requireCoreFields && (! is_string($customerId) || trim($customerId) === '')) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'customer_id must be a non-empty string.');
        }

        $billingCycle = $payload['billing_cycle'] ?? 'monthly';
        if (! is_string($billingCycle) || ! in_array($billingCycle, self::ALLOWED_BILLING_CYCLES, true)) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                'billing_cycle must be one of: ' . implode(', ', self::ALLOWED_BILLING_CYCLES) . '.'
            );
        }

        $currency = $payload['currency'] ?? 'USD';
        if (! is_string($currency) || preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'currency must be a 3-letter uppercase ISO code.');
        }

        $currentTimeEpoch = $payload['current_time_epoch'] ?? time();
        if (! is_int($currentTimeEpoch) || $currentTimeEpoch < 0) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'current_time_epoch must be a non-negative integer.');
        }

        $overdueSeconds = $payload['overdue_seconds'] ?? 0;
        if (! is_int($overdueSeconds) || $overdueSeconds < 0) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'overdue_seconds must be a non-negative integer.');
        }

        $baseBalanceCents = $payload['base_balance_cents'] ?? 0;
        if (! is_int($baseBalanceCents) || $baseBalanceCents < 0) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'base_balance_cents must be a non-negative integer.');
        }

        $snapshotThreshold = $payload['snapshot_threshold'] ?? 3;
        if (! is_int($snapshotThreshold) || $snapshotThreshold < 1) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'snapshot_threshold must be an integer >= 1.');
        }

        $compactSnapshot = $payload['compact_snapshot'] ?? false;
        if (! is_bool($compactSnapshot)) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'compact_snapshot must be a boolean.');
        }

        $quotaUnits = $payload['quota_units'] ?? 1;
        if (! is_int($quotaUnits) || $quotaUnits < 1 || $quotaUnits > 1000) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'quota_units must be an integer between 1 and 1000.');
        }

        $rawDeltas = $payload['deltas'] ?? [];
        if (! is_array($rawDeltas)) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'deltas must be a list of delta operations.');
        }

        $normalizedDeltas = [];
        foreach ($rawDeltas as $index => $rawDelta) {
            if (! is_array($rawDelta)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d] must be an object.', (int) $index));
            }

            $deltaId = $rawDelta['delta_id'] ?? null;
            if (! is_string($deltaId) || trim($deltaId) === '') {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d].delta_id must be a non-empty string.', (int) $index));
            }

            $nodeId = $rawDelta['node_id'] ?? null;
            if (! is_string($nodeId) || trim($nodeId) === '') {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d].node_id must be a non-empty string.', (int) $index));
            }

            $lamportTs = $rawDelta['lamport_ts'] ?? null;
            if (! is_int($lamportTs) || $lamportTs < 0) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d].lamport_ts must be a non-negative integer.', (int) $index));
            }

            $operation = $rawDelta['operation'] ?? null;
            if (! is_string($operation) || ! in_array($operation, self::ALLOWED_DELTA_OPERATIONS, true)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d].operation is invalid.', (int) $index));
            }

            $amountCents = $rawDelta['amount_cents'] ?? null;
            if (! is_int($amountCents) || $amountCents < 0) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d].amount_cents must be a non-negative integer.', (int) $index));
            }

            $usageUnits = $rawDelta['usage_units'] ?? 0;
            if (! is_int($usageUnits) || $usageUnits < 0) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d].usage_units must be a non-negative integer.', (int) $index));
            }

            $rawVectorClock = $rawDelta['vector_clock'] ?? [];
            if (! is_array($rawVectorClock)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d].vector_clock must be an object map.', (int) $index));
            }

            $vectorClock = [];
            foreach ($rawVectorClock as $vcNode => $vcVal) {
                if (! is_string($vcNode) || trim($vcNode) === '' || ! is_int($vcVal) || $vcVal < 0) {
                    throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('deltas[%d].vector_clock contains invalid entry.', (int) $index));
                }
                $vectorClock[trim($vcNode)] = $vcVal;
            }
            if (! array_key_exists(trim($nodeId), $vectorClock)) {
                $vectorClock[trim($nodeId)] = $lamportTs;
            }
            ksort($vectorClock);

            $normalizedDeltas[] = [
                'delta_id' => trim($deltaId),
                'node_id' => trim($nodeId),
                'lamport_ts' => $lamportTs,
                'vector_clock' => $vectorClock,
                'operation' => $operation,
                'amount_cents' => $amountCents,
                'usage_units' => $usageUnits,
            ];
        }

        $rawSteps = $payload['dunning_steps'] ?? [];
        if (! is_array($rawSteps)) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'dunning_steps must be a list of step definitions.');
        }

        $normalizedSteps = [];
        foreach ($rawSteps as $index => $rawStep) {
            if (! is_array($rawStep)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d] must be an object.', (int) $index));
            }

            $stepId = $rawStep['step_id'] ?? null;
            if (! is_string($stepId) || trim($stepId) === '') {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].step_id must be a non-empty string.', (int) $index));
            }

            $channel = $rawStep['channel'] ?? null;
            if (! is_string($channel) || ! in_array($channel, self::ALLOWED_DUNNING_CHANNELS, true)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].channel is invalid.', (int) $index));
            }

            $delaySeconds = $rawStep['delay_seconds'] ?? 0;
            if (! is_int($delaySeconds) || $delaySeconds < 0) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].delay_seconds must be a non-negative integer.', (int) $index));
            }

            $cooldownSeconds = $rawStep['cooldown_seconds'] ?? 0;
            if (! is_int($cooldownSeconds) || $cooldownSeconds < 0) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].cooldown_seconds must be a non-negative integer.', (int) $index));
            }

            $lastAttemptAt = $rawStep['last_attempt_at'] ?? null;
            if ($lastAttemptAt !== null && (! is_int($lastAttemptAt) || $lastAttemptAt < 0)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].last_attempt_at must be null or a non-negative integer.', (int) $index));
            }

            $attemptCount = $rawStep['attempt_count'] ?? 0;
            if (! is_int($attemptCount) || $attemptCount < 0) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].attempt_count must be a non-negative integer.', (int) $index));
            }

            $maxAttempts = $rawStep['max_attempts'] ?? 3;
            if (! is_int($maxAttempts) || $maxAttempts < 1) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].max_attempts must be an integer >= 1.', (int) $index));
            }

            $stepOverdue = $rawStep['overdue_seconds'] ?? null;
            if ($stepOverdue !== null && (! is_int($stepOverdue) || $stepOverdue < 0)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].overdue_seconds must be null or a non-negative integer.', (int) $index));
            }

            $requiresLiveGateway = $rawStep['requires_live_gateway'] ?? false;
            if (! is_bool($requiresLiveGateway)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', sprintf('dunning_steps[%d].requires_live_gateway must be a boolean.', (int) $index));
            }

            $normalizedSteps[] = [
                'step_id' => trim($stepId),
                'channel' => $channel,
                'delay_seconds' => $delaySeconds,
                'cooldown_seconds' => $cooldownSeconds,
                'last_attempt_at' => $lastAttemptAt,
                'attempt_count' => $attemptCount,
                'max_attempts' => $maxAttempts,
                'overdue_seconds' => $stepOverdue,
                'requires_live_gateway' => $requiresLiveGateway,
            ];
        }

        return [
            'subscription_id' => is_string($subscriptionId) ? trim($subscriptionId) : '',
            'customer_id' => is_string($customerId) ? trim($customerId) : '',
            'billing_cycle' => $billingCycle,
            'currency' => $currency,
            'current_time_epoch' => $currentTimeEpoch,
            'overdue_seconds' => $overdueSeconds,
            'base_balance_cents' => $baseBalanceCents,
            'snapshot_threshold' => $snapshotThreshold,
            'compact_snapshot' => $compactSnapshot,
            'quota_units' => $quotaUnits,
            'deltas' => $normalizedDeltas,
            'dunning_steps' => $normalizedSteps,
        ];
    }

    /**
     * Performs conflict-free Lamport/vector-clock delta reconciliation, deterministic snapshot compaction,
     * non-short-circuiting dunning step evaluation with unconditional cooldown enforcement, and
     * CloudEvents 1.0 + HMAC-SHA256 audit sealing.
     *
     * @param  array{
     *     subscription_id: string,
     *     customer_id: string,
     *     billing_cycle: string,
     *     currency: string,
     *     current_time_epoch: int,
     *     overdue_seconds: int,
     *     base_balance_cents: int,
     *     snapshot_threshold: int,
     *     compact_snapshot: bool,
     *     quota_units: int,
     *     deltas: array<int, array{
     *         delta_id: string,
     *         node_id: string,
     *         lamport_ts: int,
     *         vector_clock: array<string, int>,
     *         operation: string,
     *         amount_cents: int,
     *         usage_units: int
     *     }>,
     *     dunning_steps: array<int, array{
     *         step_id: string,
     *         channel: string,
     *         delay_seconds: int,
     *         cooldown_seconds: int,
     *         last_attempt_at: ?int,
     *         attempt_count: int,
     *         max_attempts: int,
     *         overdue_seconds: ?int,
     *         requires_live_gateway: bool
     *     }>
     * }  $validated
     * @return array{result: array<string, mixed>, audit_checksum: string}
     */
    private function computeDunningState(
        string $tenantId,
        string $recordId,
        array $validated,
        bool $degraded,
        string $signingSecret,
    ): array {
        $reconciliation = $this->reconcileDeltas(
            $validated['base_balance_cents'],
            $validated['deltas'],
            $validated['snapshot_threshold'],
            $validated['compact_snapshot'],
            $signingSecret,
        );

        $dunning = $this->evaluateDunningSteps(
            $validated['dunning_steps'],
            $validated['current_time_epoch'],
            $validated['overdue_seconds'],
            $degraded,
        );

        $auditSubject = [
            'feature_id' => self::FEATURE_ID,
            'tenant_id' => $tenantId,
            'subscription_id' => $validated['subscription_id'],
            'customer_id' => $validated['customer_id'],
            'billing_cycle' => $validated['billing_cycle'],
            'currency' => $validated['currency'],
            'degraded_mode' => $degraded,
            'reconciliation' => $reconciliation,
            'dunning' => $dunning,
        ];

        $auditChecksum = InvoiseCrypto::canonicalPayloadChecksum($auditSubject, $signingSecret);

        $cloudEvent = TenantResilienceGuard::buildCloudEvent(
            eventType: self::EVENT_TYPE,
            source: self::EVENT_SOURCE,
            tenantId: $tenantId,
            subjectId: $recordId,
            data: [
                'subscription_id' => $validated['subscription_id'],
                'customer_id' => $validated['customer_id'],
                'billing_cycle' => $validated['billing_cycle'],
                'currency' => $validated['currency'],
                'net_balance_cents' => $reconciliation['net_balance_cents'],
                'total_usage_units' => $reconciliation['total_usage_units'],
                'lamport_clock' => $reconciliation['lamport_clock'],
                'vector_clock' => $reconciliation['vector_clock'],
                'snapshot_compacted' => $reconciliation['snapshot']['compacted'],
                'snapshot_digest' => $reconciliation['snapshot']['snapshot_digest'],
                'executed_step_ids' => $dunning['executed_step_ids'],
                'cooldown_skipped_step_ids' => $dunning['cooldown_skipped_step_ids'],
                'degraded_mode' => $degraded,
                'audit_checksum' => $auditChecksum,
            ],
            signingSecret: $signingSecret,
        );

        return [
            'audit_checksum' => $auditChecksum,
            'result' => [
                'feature_id' => self::FEATURE_ID,
                'subscription_id' => $validated['subscription_id'],
                'customer_id' => $validated['customer_id'],
                'billing_cycle' => $validated['billing_cycle'],
                'currency' => $validated['currency'],
                'degraded_mode' => $degraded,
                'reconciliation' => $reconciliation,
                'dunning' => $dunning,
                'audit_checksum' => $auditChecksum,
                'cloud_event' => $cloudEvent,
            ],
        ];
    }

    /**
     * Conflict-free delta reconciliation using deterministic Lamport/vector-clock ordering
     * and deterministic snapshot compaction.
     *
     * @param  array<int, array{
     *     delta_id: string,
     *     node_id: string,
     *     lamport_ts: int,
     *     vector_clock: array<string, int>,
     *     operation: string,
     *     amount_cents: int,
     *     usage_units: int
     * }>  $deltas
     * @return array{
     *     ordered_delta_ids: array<int, string>,
     *     deduplicated_count: int,
     *     lamport_clock: int,
     *     vector_clock: array<string, int>,
     *     net_balance_cents: int,
     *     credit_overflow_cents: int,
     *     total_usage_units: int,
     *     snapshot: array{
     *         compacted: bool,
     *         compacted_delta_count: int,
     *         compacted_delta_ids: array<int, string>,
     *         retained_delta_ids: array<int, string>,
     *         checkpoint_lamport_ts: int,
     *         checkpoint_vector_clock: array<string, int>,
     *         net_balance_cents: int,
     *         total_usage_units: int,
     *         snapshot_digest: string
     *     }
     * }
     */
    private function reconcileDeltas(
        int $baseBalanceCents,
        array $deltas,
        int $snapshotThreshold,
        bool $forceCompaction,
        string $signingSecret,
    ): array {
        // Conflict-free idempotent deduplication by delta_id (higher Lamport/node wins on duplicate id)
        $uniqueById = [];
        $deduplicatedCount = 0;
        foreach ($deltas as $delta) {
            $id = $delta['delta_id'];
            if (array_key_exists($id, $uniqueById)) {
                $deduplicatedCount++;
                $prev = $uniqueById[$id];
                $cmp = ($delta['lamport_ts'] <=> $prev['lamport_ts'])
                    ?: strcmp($delta['node_id'], $prev['node_id']);
                if ($cmp > 0) {
                    $uniqueById[$id] = $delta;
                }
            } else {
                $uniqueById[$id] = $delta;
            }
        }

        $ordered = array_values($uniqueById);

        // Deterministic total order: (lamport_ts ASC, node_id ASC, delta_id ASC)
        usort($ordered, static function (array $a, array $b): int {
            return ($a['lamport_ts'] <=> $b['lamport_ts'])
                ?: strcmp($a['node_id'], $b['node_id'])
                ?: strcmp($a['delta_id'], $b['delta_id']);
        });

        $mergedVectorClock = [];
        $maxLamport = 0;
        $balance = $baseBalanceCents;
        $creditOverflow = 0;
        $totalUsageUnits = 0;
        $orderedDeltaIds = [];

        foreach ($ordered as $delta) {
            $orderedDeltaIds[] = $delta['delta_id'];
            if ($delta['lamport_ts'] > $maxLamport) {
                $maxLamport = $delta['lamport_ts'];
            }

            foreach ($delta['vector_clock'] as $vcNode => $vcValue) {
                $mergedVectorClock[$vcNode] = max($mergedVectorClock[$vcNode] ?? 0, $vcValue);
            }

            $totalUsageUnits += $delta['usage_units'];

            if (in_array($delta['operation'], ['charge', 'usage_meter', 'fee'], true)) {
                $balance += $delta['amount_cents'];
            } else {
                $remaining = $balance - $delta['amount_cents'];
                if ($remaining < 0) {
                    $creditOverflow += abs($remaining);
                    $balance = 0;
                } else {
                    $balance = $remaining;
                }
            }
        }

        ksort($mergedVectorClock);

        $shouldCompact = $forceCompaction || count($ordered) >= $snapshotThreshold;
        $compactedDeltaIds = $shouldCompact ? $orderedDeltaIds : [];
        $retainedDeltaIds = $shouldCompact ? [] : $orderedDeltaIds;

        $snapshotCore = [
            'compacted' => $shouldCompact,
            'compacted_delta_count' => count($compactedDeltaIds),
            'compacted_delta_ids' => $compactedDeltaIds,
            'retained_delta_ids' => $retainedDeltaIds,
            'checkpoint_lamport_ts' => $maxLamport,
            'checkpoint_vector_clock' => $mergedVectorClock,
            'net_balance_cents' => $balance,
            'total_usage_units' => $totalUsageUnits,
        ];

        $snapshotDigest = InvoiseCrypto::canonicalPayloadChecksum($snapshotCore, $signingSecret);

        return [
            'ordered_delta_ids' => $orderedDeltaIds,
            'deduplicated_count' => $deduplicatedCount,
            'lamport_clock' => $maxLamport,
            'vector_clock' => $mergedVectorClock,
            'net_balance_cents' => $balance,
            'credit_overflow_cents' => $creditOverflow,
            'total_usage_units' => $totalUsageUnits,
            'snapshot' => array_merge($snapshotCore, [
                'snapshot_digest' => $snapshotDigest,
            ]),
        ];
    }

    /**
     * Evaluates ALL dunning steps without short-circuiting and enforces cooldown windows
     * unconditionally, including when the tenant is in degraded mode.
     *
     * @param  array<int, array{
     *     step_id: string,
     *     channel: string,
     *     delay_seconds: int,
     *     cooldown_seconds: int,
     *     last_attempt_at: ?int,
     *     attempt_count: int,
     *     max_attempts: int,
     *     overdue_seconds: ?int,
     *     requires_live_gateway: bool
     * }>  $steps
     * @return array{
     *     evaluated_count: int,
     *     executed_step_ids: array<int, string>,
     *     queued_degraded_step_ids: array<int, string>,
     *     cooldown_skipped_step_ids: array<int, string>,
     *     deferred_step_ids: array<int, string>,
     *     exhausted_step_ids: array<int, string>,
     *     non_short_circuiting: bool,
     *     cooldown_enforced_in_degraded_mode: bool,
     *     steps: array<int, array<string, mixed>>
     * }
     */
    private function evaluateDunningSteps(
        array $steps,
        int $currentTimeEpoch,
        int $globalOverdueSeconds,
        bool $degraded,
    ): array {
        $executedStepIds = [];
        $queuedDegradedStepIds = [];
        $cooldownSkippedStepIds = [];
        $deferredStepIds = [];
        $exhaustedStepIds = [];
        $evaluatedSteps = [];

        // CRITICAL: Iterate through EVERY step (never short-circuit on first match or first cooldown)
        foreach ($steps as $step) {
            $stepId = $step['step_id'];
            $effectiveOverdue = $step['overdue_seconds'] ?? $globalOverdueSeconds;

            if ($step['attempt_count'] >= $step['max_attempts']) {
                $exhaustedStepIds[] = $stepId;
                $evaluatedSteps[] = [
                    'step_id' => $stepId,
                    'channel' => $step['channel'],
                    'status' => 'exhausted',
                    'reason' => 'MAX_ATTEMPTS_REACHED',
                    'cooldown_enforced' => false,
                    'cooldown_remaining_seconds' => 0,
                    'degraded_mode_active' => $degraded,
                    'next_eligible_at' => null,
                ];
                continue;
            }

            if ($effectiveOverdue < $step['delay_seconds']) {
                $deferredStepIds[] = $stepId;
                $evaluatedSteps[] = [
                    'step_id' => $stepId,
                    'channel' => $step['channel'],
                    'status' => 'deferred_schedule',
                    'reason' => 'DELAY_WINDOW_NOT_REACHED',
                    'cooldown_enforced' => false,
                    'cooldown_remaining_seconds' => 0,
                    'degraded_mode_active' => $degraded,
                    'next_eligible_at' => $currentTimeEpoch + ($step['delay_seconds'] - $effectiveOverdue),
                ];
                continue;
            }

            // CRITICAL: ALWAYS enforce cooldown windows, even when $degraded is true
            if ($step['last_attempt_at'] !== null && $step['cooldown_seconds'] > 0) {
                $elapsedSinceLast = $currentTimeEpoch - $step['last_attempt_at'];
                if ($elapsedSinceLast < $step['cooldown_seconds']) {
                    $remainingCooldown = $step['cooldown_seconds'] - max(0, $elapsedSinceLast);
                    $cooldownSkippedStepIds[] = $stepId;
                    $evaluatedSteps[] = [
                        'step_id' => $stepId,
                        'channel' => $step['channel'],
                        'status' => 'skipped_cooldown',
                        'reason' => 'COOLDOWN_ACTIVE',
                        'cooldown_enforced' => true,
                        'cooldown_remaining_seconds' => $remainingCooldown,
                        'degraded_mode_active' => $degraded,
                        'next_eligible_at' => $step['last_attempt_at'] + $step['cooldown_seconds'],
                    ];
                    continue;
                }
            }

            if ($degraded && $step['requires_live_gateway']) {
                $queuedDegradedStepIds[] = $stepId;
                $evaluatedSteps[] = [
                    'step_id' => $stepId,
                    'channel' => $step['channel'],
                    'status' => 'queued_degraded_fallback',
                    'reason' => 'TENANT_DEGRADED_FALLBACK',
                    'cooldown_enforced' => true,
                    'cooldown_remaining_seconds' => 0,
                    'degraded_mode_active' => true,
                    'next_eligible_at' => $currentTimeEpoch + $step['cooldown_seconds'],
                ];
                continue;
            }

            $executedStepIds[] = $stepId;
            $evaluatedSteps[] = [
                'step_id' => $stepId,
                'channel' => $step['channel'],
                'status' => 'executed',
                'reason' => 'ELIGIBLE_AND_DISPATCHED',
                'cooldown_enforced' => true,
                'cooldown_remaining_seconds' => 0,
                'degraded_mode_active' => $degraded,
                'next_eligible_at' => $currentTimeEpoch + $step['cooldown_seconds'],
            ];
        }

        return [
            'evaluated_count' => count($evaluatedSteps),
            'executed_step_ids' => $executedStepIds,
            'queued_degraded_step_ids' => $queuedDegradedStepIds,
            'cooldown_skipped_step_ids' => $cooldownSkippedStepIds,
            'deferred_step_ids' => $deferredStepIds,
            'exhausted_step_ids' => $exhaustedStepIds,
            'non_short_circuiting' => true,
            'cooldown_enforced_in_degraded_mode' => true,
            'steps' => $evaluatedSteps,
        ];
    }

    private function measureLatencyMs(int $startedAtNs): int
    {
        $elapsedNs = max(0, hrtime(true) - $startedAtNs);

        return (int) round($elapsedNs / 1_000_000);
    }

    private function resolveSigningSecret(): string
    {
        if ($this->signingSecret !== null && strlen($this->signingSecret) >= 16) {
            return $this->signingSecret;
        }

        try {
            return TenantResilienceGuard::resolveSigningSecret();
        } catch (ProdFeatureException $e) {
            throw $e;
        } catch (\Throwable) {
            $envSecret = getenv('INVOISE_SIGNING_SECRET');
            if (is_string($envSecret) && strlen($envSecret) >= 16) {
                return $envSecret;
            }

            throw new ProdFeatureException(
                500,
                'SIGNING_SECRET_UNCONFIGURED',
                'Validated INVOISE_SIGNING_SECRET (>= 16 bytes) must be configured in environment.',
                retryable: false,
            );
        }
    }
}
