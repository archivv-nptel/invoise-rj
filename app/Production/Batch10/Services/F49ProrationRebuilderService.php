<?php

declare(strict_types=1);

namespace App\Production\Batch10\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Repositories\F49ProrationRebuilderRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F49: Mid-Cycle Proration & Backdated Rebuilder — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Second-accurate timeline validation (period_start_ts < period_end_ts, period_start_ts <= change_ts <= period_end_ts)
 *  - Exact integer-cent proration with half-up rounding (zero float drift)
 *  - Immutable closed-period / downgrade credit-memo issuance with deterministic ID & SHA-256 digest
 *  - [SES-2] deterministic draft proration diff fallback when tenant control-plane degrades
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F49ProrationRebuilderService
{
    public const EVENT_TYPE = 'com.meridian.r20.mid_cycle_proration_backdated_rebuilder.v1';
    public const SOURCE = '/api/v2/invoise_rj/proration-rebuilder';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/mid-cycle-proration-backdated-rebuilder';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F49ProrationRebuilderRepository $repository,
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
        $computed = $this->computeProration($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $status = $degraded
            ? 'degraded_draft_diff'
            : ((bool) $computed['credit_note_issued'] ? 'credit_memo_issued' : 'prorated');

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f49_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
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
                'currency' => $validated['currency'],
                'net_delta_cents' => $computed['net_delta_cents'],
                'credit_note_issued' => $computed['credit_note_issued'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Proration rebuild record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Proration rebuild record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeProration($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $status = $degraded
            ? 'degraded_draft_diff'
            : ((bool) $computed['credit_note_issued'] ? 'credit_memo_issued' : 'prorated');

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $status,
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
                'net_delta_cents' => $computed['net_delta_cents'],
                'credit_note_issued' => $computed['credit_note_issued'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Proration rebuild record not found.', retryable: false);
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
     *   currency: string,
     *   period_start_ts: int,
     *   period_end_ts: int,
     *   change_ts: int,
     *   old_plan_cents: int,
     *   new_plan_cents: int,
     *   period_closed: bool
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
        if (! preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/', $subscriptionId)) {
            throw new ProdFeatureException(
                400,
                'INVALID_SUBSCRIPTION_ID',
                'subscription_id must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$.',
                retryable: false,
            );
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(
                400,
                'INVALID_CURRENCY',
                'currency must be a 3-letter ISO 4217 code.',
                retryable: false,
            );
        }

        $periodStartTs = $this->parseIntField($payload['period_start_ts'] ?? null, 'INVALID_PRORATION_WINDOW', 'period_start_ts must be a positive integer timestamp.');
        $periodEndTs = $this->parseIntField($payload['period_end_ts'] ?? null, 'INVALID_PRORATION_WINDOW', 'period_end_ts must be a positive integer timestamp.');
        $changeTs = $this->parseIntField($payload['change_ts'] ?? null, 'INVALID_PRORATION_WINDOW', 'change_ts must be an integer timestamp.');

        if ($periodStartTs <= 0 || $periodEndTs <= $periodStartTs) {
            throw new ProdFeatureException(
                400,
                'INVALID_PRORATION_WINDOW',
                'period_start_ts must be > 0 and period_end_ts must be strictly greater than period_start_ts.',
                retryable: false,
            );
        }

        if ($changeTs < $periodStartTs || $changeTs > $periodEndTs) {
            throw new ProdFeatureException(
                400,
                'INVALID_PRORATION_WINDOW',
                'change_ts must satisfy period_start_ts <= change_ts <= period_end_ts.',
                retryable: false,
            );
        }

        $oldPlanCents = $this->parseIntField($payload['old_plan_cents'] ?? null, 'INVALID_PLAN_AMOUNT', 'old_plan_cents must be an integer >= 0.');
        $newPlanCents = $this->parseIntField($payload['new_plan_cents'] ?? null, 'INVALID_PLAN_AMOUNT', 'new_plan_cents must be an integer >= 0.');

        if ($oldPlanCents < 0 || $newPlanCents < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_PLAN_AMOUNT',
                'old_plan_cents and new_plan_cents must be >= 0.',
                retryable: false,
            );
        }

        $periodClosed = filter_var($payload['period_closed'] ?? false, FILTER_VALIDATE_BOOL);

        return [
            'contract_version' => $contractVersion,
            'subscription_id' => $subscriptionId,
            'currency' => $currency,
            'period_start_ts' => $periodStartTs,
            'period_end_ts' => $periodEndTs,
            'change_ts' => $changeTs,
            'old_plan_cents' => $oldPlanCents,
            'new_plan_cents' => $newPlanCents,
            'period_closed' => $periodClosed,
        ];
    }

    private function parseIntField(mixed $value, string $errorCode, string $message): int
    {
        if (is_int($value)) {
            return $value;
        }

        if (is_string($value) && preg_match('/^-?\d+$/', trim($value))) {
            return (int) trim($value);
        }

        throw new ProdFeatureException(400, $errorCode, $message, retryable: false);
    }

    /**
     * Exact integer-cent proration with half-up rounding and immutable credit-memo issuance.
     *
     * @param  array{
     *   contract_version: string,
     *   subscription_id: string,
     *   currency: string,
     *   period_start_ts: int,
     *   period_end_ts: int,
     *   change_ts: int,
     *   old_plan_cents: int,
     *   new_plan_cents: int,
     *   period_closed: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeProration(
        array $validated,
        string $tenantId,
        bool $degraded,
    ): array {
        $totalSeconds = $validated['period_end_ts'] - $validated['period_start_ts'];
        $remainingSeconds = $validated['period_end_ts'] - $validated['change_ts'];
        $elapsedSeconds = $totalSeconds - $remainingSeconds;
        $halfTotal = intdiv($totalSeconds, 2);

        $unusedOldCreditCents = intdiv($validated['old_plan_cents'] * $remainingSeconds + $halfTotal, $totalSeconds);
        $newPlanChargeCents = intdiv($validated['new_plan_cents'] * $remainingSeconds + $halfTotal, $totalSeconds);
        $netDeltaCents = $newPlanChargeCents - $unusedOldCreditCents;

        $requiresCreditMemo = $validated['period_closed'] || $netDeltaCents < 0;
        $creditNoteIssued = ! $degraded && $requiresCreditMemo;

        $creditNoteId = null;
        $creditNoteSha256 = null;
        if ($creditNoteIssued) {
            $canonicalMemo = [
                'tenant_id' => $tenantId,
                'subscription_id' => $validated['subscription_id'],
                'currency' => $validated['currency'],
                'period_start_ts' => $validated['period_start_ts'],
                'period_end_ts' => $validated['period_end_ts'],
                'change_ts' => $validated['change_ts'],
                'old_plan_cents' => $validated['old_plan_cents'],
                'new_plan_cents' => $validated['new_plan_cents'],
                'unused_old_credit_cents' => $unusedOldCreditCents,
                'new_plan_charge_cents' => $newPlanChargeCents,
                'net_delta_cents' => $netDeltaCents,
                'period_closed' => $validated['period_closed'],
            ];
            $creditNoteSha256 = hash('sha256', (string) json_encode($canonicalMemo, JSON_UNESCAPED_SLASHES));
            $creditNoteId = 'cn_' . substr($creditNoteSha256, 0, 16);
        }

        return [
            'contract_version' => $validated['contract_version'],
            'subscription_id' => $validated['subscription_id'],
            'currency' => $validated['currency'],
            'total_seconds' => $totalSeconds,
            'elapsed_seconds' => $elapsedSeconds,
            'remaining_seconds' => $remainingSeconds,
            'unused_old_credit_cents' => $unusedOldCreditCents,
            'new_plan_charge_cents' => $newPlanChargeCents,
            'net_delta_cents' => $netDeltaCents,
            'rounding_mode' => 'half_up_integer',
            'period_closed' => $validated['period_closed'],
            'closed_period_mutated' => false,
            'draft_diff_only' => $degraded,
            'credit_note_issued' => $creditNoteIssued,
            'credit_note_id' => $creditNoteId,
            'credit_note_sha256' => $creditNoteSha256,
        ];
    }
}
