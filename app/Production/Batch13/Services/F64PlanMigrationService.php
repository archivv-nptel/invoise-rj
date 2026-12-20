<?php

declare(strict_types=1);

namespace App\Production\Batch13\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch13\Repositories\F64PlanMigrationRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F64: Plan-Migration & Grandfathering Orchestrator — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Advance-notice compliance guard rejecting price increases without grandfathering and < 30 days notice (400)
 *  - Deterministic wave planner, grandfathering zero-delta math, and integer-cent ARPU/MRR lift
 *  - SLA duration estimate (cohort_size / 200 seconds; 50k subs = 250s < 300s SLA)
 *  - [SES-2] deterministic fallback when tenant degrades: dry-run preview without live migration waves
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F64PlanMigrationService
{
    public const EVENT_TYPE = 'com.meridian.r20.plan_migration_grandfathering_orchestrator.v1';
    public const SOURCE = '/api/v2/invoise_rj/plan-migration';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const MIN_NOTICE_LEAD_DAYS = 30;
    private const SLA_TARGET_SECONDS = 300;
    private const SUBS_PER_SECOND = 200;

    public function __construct(
        private readonly F64PlanMigrationRepository $repository,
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
        $computed = $this->computeMigrationPlan($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f64_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['status'],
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
                'migration_id' => $validated['migration_id'],
                'wave_count' => $computed['wave_count'],
                'total_monthly_mrr_lift_cents' => $computed['total_monthly_mrr_lift_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Plan migration record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Plan migration record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeMigrationPlan($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['status'],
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
     * @return array{id: string, deleted: bool, quota_refunded: bool, immutable_quota_consumed: int}
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Plan migration record not found.', retryable: false);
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
     *   migration_id: string,
     *   legacy_plan_id: string,
     *   target_plan_id: string,
     *   currency: string,
     *   legacy_price_cents: int,
     *   new_price_cents: int,
     *   cohort_size: int,
     *   wave_batch_size: int,
     *   notice_lead_days: int,
     *   grandfather_cohort: bool
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $migrationId = trim((string) ($payload['migration_id'] ?? ''));
        $legacyPlanId = trim((string) ($payload['legacy_plan_id'] ?? ''));
        $targetPlanId = trim((string) ($payload['target_plan_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));

        if ($migrationId === '' || $legacyPlanId === '' || $targetPlanId === '' || ! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(
                400,
                'INVALID_MIGRATION_PAYLOAD',
                'migration_id, legacy_plan_id, target_plan_id, and 3-letter ISO currency are required.',
                retryable: false,
            );
        }

        $legacyPriceCents = isset($payload['legacy_price_cents']) && is_numeric($payload['legacy_price_cents'])
            ? (int) $payload['legacy_price_cents']
            : 0;
        $newPriceCents = isset($payload['new_price_cents']) && is_numeric($payload['new_price_cents'])
            ? (int) $payload['new_price_cents']
            : 0;
        if ($legacyPriceCents <= 0 || $newPriceCents <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_PLAN_PRICE',
                'legacy_price_cents and new_price_cents must be integers > 0.',
                retryable: false,
            );
        }

        $cohortSize = isset($payload['cohort_size']) && is_numeric($payload['cohort_size'])
            ? (int) $payload['cohort_size']
            : 0;
        if ($cohortSize < 1 || $cohortSize > 500_000) {
            throw new ProdFeatureException(
                400,
                'INVALID_COHORT_SIZE',
                'cohort_size must be between 1 and 500000.',
                retryable: false,
            );
        }

        $waveBatchSize = isset($payload['wave_batch_size']) && is_numeric($payload['wave_batch_size'])
            ? (int) $payload['wave_batch_size']
            : 0;
        if ($waveBatchSize < 1 || $waveBatchSize > 10_000) {
            throw new ProdFeatureException(
                400,
                'INVALID_WAVE_BATCH_SIZE',
                'wave_batch_size must be between 1 and 10000.',
                retryable: false,
            );
        }

        $noticeLeadDays = isset($payload['notice_lead_days']) && is_numeric($payload['notice_lead_days'])
            ? (int) $payload['notice_lead_days']
            : -1;
        if ($noticeLeadDays < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_NOTICE_LEAD_DAYS',
                'notice_lead_days must be an integer >= 0.',
                retryable: false,
            );
        }

        $rawGrandfather = $payload['grandfather_cohort'] ?? false;
        $grandfatherCohort = is_bool($rawGrandfather)
            ? $rawGrandfather
            : filter_var($rawGrandfather, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($grandfatherCohort === null) {
            throw new ProdFeatureException(
                400,
                'INVALID_GRANDFATHER_FLAG',
                'grandfather_cohort must be a boolean.',
                retryable: false,
            );
        }

        if ($newPriceCents > $legacyPriceCents && ! $grandfatherCohort && $noticeLeadDays < self::MIN_NOTICE_LEAD_DAYS) {
            throw new ProdFeatureException(
                400,
                'ADVANCE_NOTICE_COMPLIANCE_VIOLATION',
                'Price increases for non-grandfathered cohorts require at least 30 days advance notice.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'migration_id' => $migrationId,
            'legacy_plan_id' => $legacyPlanId,
            'target_plan_id' => $targetPlanId,
            'currency' => $currency,
            'legacy_price_cents' => $legacyPriceCents,
            'new_price_cents' => $newPriceCents,
            'cohort_size' => $cohortSize,
            'wave_batch_size' => $waveBatchSize,
            'notice_lead_days' => $noticeLeadDays,
            'grandfather_cohort' => $grandfatherCohort,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   migration_id: string,
     *   legacy_plan_id: string,
     *   target_plan_id: string,
     *   currency: string,
     *   legacy_price_cents: int,
     *   new_price_cents: int,
     *   cohort_size: int,
     *   wave_batch_size: int,
     *   notice_lead_days: int,
     *   grandfather_cohort: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeMigrationPlan(
        array $validated,
        string $tenantId,
        bool $degraded,
    ): array {
        $cohortSize = $validated['cohort_size'];
        $waveBatchSize = $validated['wave_batch_size'];
        $legacyPriceCents = $validated['legacy_price_cents'];
        $newPriceCents = $validated['new_price_cents'];
        $grandfatherCohort = $validated['grandfather_cohort'];

        $waveCount = (int) ceil($cohortSize / $waveBatchSize);
        $effectiveNewPriceCents = $grandfatherCohort ? $legacyPriceCents : $newPriceCents;
        $monthlyArpuDeltaCents = $effectiveNewPriceCents - $legacyPriceCents;
        $totalMonthlyMrrLiftCents = $monthlyArpuDeltaCents * $cohortSize;
        $previewEmailScheduled = (! $degraded && ! $grandfatherCohort && $newPriceCents > $legacyPriceCents);
        $estimatedDurationSeconds = max(1, (int) ceil($cohortSize / self::SUBS_PER_SECOND));

        $status = $degraded
            ? 'degraded_dry_run_preview'
            : ($grandfatherCohort ? 'cohort_grandfathered' : 'migration_waves_scheduled');

        $migrationPlanSha256 = hash('sha256', implode('|', [
            $tenantId,
            $validated['migration_id'],
            $validated['legacy_plan_id'],
            $validated['target_plan_id'],
            $validated['currency'],
            (string) $legacyPriceCents,
            (string) $effectiveNewPriceCents,
            (string) $cohortSize,
            (string) $waveBatchSize,
            (string) $waveCount,
            $grandfatherCohort ? '1' : '0',
            $degraded ? 'dry_run' : 'live',
        ]));

        return [
            'contract_version' => $validated['contract_version'],
            'status' => $status,
            'migration_id' => $validated['migration_id'],
            'legacy_plan_id' => $validated['legacy_plan_id'],
            'target_plan_id' => $validated['target_plan_id'],
            'currency' => $validated['currency'],
            'cohort_size' => $cohortSize,
            'wave_batch_size' => $waveBatchSize,
            'wave_count' => $waveCount,
            'live_waves_scheduled' => ! $degraded,
            'grandfather_cohort' => $grandfatherCohort,
            'legacy_price_cents' => $legacyPriceCents,
            'new_price_cents' => $newPriceCents,
            'effective_new_price_cents' => $effectiveNewPriceCents,
            'monthly_arpu_delta_cents' => $monthlyArpuDeltaCents,
            'total_monthly_mrr_lift_cents' => $totalMonthlyMrrLiftCents,
            'notice_lead_days' => $validated['notice_lead_days'],
            'preview_email_scheduled' => $previewEmailScheduled,
            'estimated_duration_seconds' => $estimatedDurationSeconds,
            'migration_plan_sha256' => $migrationPlanSha256,
            'sla' => [
                'target_seconds' => self::SLA_TARGET_SECONDS,
                'estimated_duration_seconds' => $estimatedDurationSeconds,
                'sla_met' => $estimatedDurationSeconds <= self::SLA_TARGET_SECONDS,
            ],
        ];
    }
}
