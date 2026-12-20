<?php

declare(strict_types=1);

namespace App\Production\Batch14\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch14\Repositories\F68RetainerBurndownRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F68: Milestone, Progress & Retainer Burn-Down — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Contract-cap and prior/current drawdown validation (rejects prior_drawn_cents > contract_cap_cents with 400)
 *  - Exact integer-cent auto-drawdown, 80% scope-creep alert (burn_ratio_bps >= 8000), and zero-unbilled-hours calculation
 *  - [SES-2] deterministic fallback when tenant degrades: logs drawdown entry without dispatching client alert webhook
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F68RetainerBurndownService
{
    public const EVENT_TYPE = 'com.meridian.r20.milestone_progress_retainer_burndown.v1';
    public const SOURCE = '/api/v2/invoise_rj/milestone-progress-retainer-burn-down';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F68RetainerBurndownRepository $repository,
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
        $computed = $this->computeBurndown($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f68_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['burn_status'],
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
                'contract_id' => $validated['contract_id'],
                'client_id' => $validated['client_id'],
                'total_drawn_cents' => $computed['total_drawn_cents'],
                'overage_cents' => $computed['overage_cents'],
                'burn_ratio_bps' => $computed['burn_ratio_bps'],
                'scope_creep_alert_triggered' => $computed['scope_creep_alert_triggered'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Retainer burn-down record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Retainer burn-down record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeBurndown($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['burn_status'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Retainer burn-down record not found.', retryable: false);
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
     *   contract_id: string,
     *   client_id: string,
     *   billing_mode: string,
     *   currency: string,
     *   contract_cap_cents: int,
     *   prior_drawn_cents: int,
     *   current_draw_cents: int,
     *   hourly_rate_cents: int,
     *   unbilled_hours_minutes: int
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $contractId = trim((string) ($payload['contract_id'] ?? ''));
        $clientId = trim((string) ($payload['client_id'] ?? ''));
        $billingMode = strtolower(trim((string) ($payload['billing_mode'] ?? '')));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));

        $contractCapCents = isset($payload['contract_cap_cents']) && is_numeric($payload['contract_cap_cents'])
            ? (int) $payload['contract_cap_cents']
            : 0;
        $priorDrawnCents = isset($payload['prior_drawn_cents']) && is_numeric($payload['prior_drawn_cents'])
            ? (int) $payload['prior_drawn_cents']
            : -1;
        $currentDrawCents = isset($payload['current_draw_cents']) && is_numeric($payload['current_draw_cents'])
            ? (int) $payload['current_draw_cents']
            : 0;
        $hourlyRateCents = isset($payload['hourly_rate_cents']) && is_numeric($payload['hourly_rate_cents'])
            ? (int) $payload['hourly_rate_cents']
            : 0;
        $unbilledHoursMinutes = isset($payload['unbilled_hours_minutes']) && is_numeric($payload['unbilled_hours_minutes'])
            ? (int) $payload['unbilled_hours_minutes']
            : -1;

        if ($contractId === '' || $clientId === '' || ! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(400, 'INVALID_RETAINER_PAYLOAD', 'contract_id, client_id, and 3-letter ISO currency are required.', retryable: false);
        }

        if (! in_array($billingMode, ['retainer', 'milestone', 'progress'], true)) {
            throw new ProdFeatureException(400, 'INVALID_BILLING_MODE', 'billing_mode must be retainer, milestone, or progress.', retryable: false);
        }

        if ($contractCapCents <= 0 || $priorDrawnCents < 0 || $currentDrawCents <= 0 || $hourlyRateCents <= 0 || $unbilledHoursMinutes < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_DRAWDOWN_AMOUNTS',
                'contract_cap_cents > 0, prior_drawn_cents >= 0, current_draw_cents > 0, hourly_rate_cents > 0, and unbilled_hours_minutes >= 0 are required.',
                retryable: false,
            );
        }

        if ($priorDrawnCents > $contractCapCents) {
            throw new ProdFeatureException(
                400,
                'PRIOR_DRAWDOWN_EXCEEDS_CAP',
                'prior_drawn_cents cannot exceed contract_cap_cents.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'contract_id' => $contractId,
            'client_id' => $clientId,
            'billing_mode' => $billingMode,
            'currency' => $currency,
            'contract_cap_cents' => $contractCapCents,
            'prior_drawn_cents' => $priorDrawnCents,
            'current_draw_cents' => $currentDrawCents,
            'hourly_rate_cents' => $hourlyRateCents,
            'unbilled_hours_minutes' => $unbilledHoursMinutes,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   contract_id: string,
     *   client_id: string,
     *   billing_mode: string,
     *   currency: string,
     *   contract_cap_cents: int,
     *   prior_drawn_cents: int,
     *   current_draw_cents: int,
     *   hourly_rate_cents: int,
     *   unbilled_hours_minutes: int
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeBurndown(array $validated, string $tenantId, bool $degraded): array
    {
        $contractCapCents = $validated['contract_cap_cents'];
        $priorDrawnCents = $validated['prior_drawn_cents'];
        $currentDrawCents = $validated['current_draw_cents'];
        $hourlyRateCents = $validated['hourly_rate_cents'];
        $unbilledHoursMinutes = $validated['unbilled_hours_minutes'];

        $totalDrawnCents = $priorDrawnCents + $currentDrawCents;
        $remainingCapCents = max(0, $contractCapCents - $totalDrawnCents);
        $overageCents = max(0, $totalDrawnCents - $contractCapCents);
        $burnRatioBps = intdiv($totalDrawnCents * 10000, $contractCapCents);
        $scopeCreepAlertTriggered = $burnRatioBps >= 8000;
        $unbilledHoursCents = intdiv($unbilledHoursMinutes * $hourlyRateCents + 30, 60);

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'burn_status' => 'degraded_burn_logged_only',
                'total_drawn_cents' => $totalDrawnCents,
                'remaining_cap_cents' => $remainingCapCents,
                'overage_cents' => $overageCents,
                'burn_ratio_bps' => $burnRatioBps,
                'scope_creep_alert_triggered' => $scopeCreepAlertTriggered,
                'client_alert_dispatched' => false,
                'unbilled_hours_cents' => $unbilledHoursCents,
                'burn_log_sha256' => hash('sha256', $tenantId . '|' . $validated['contract_id'] . '|' . $totalDrawnCents . '|degraded'),
            ];
        }

        $status = $overageCents > 0
            ? 'cap_exceeded_overage_billed'
            : ($scopeCreepAlertTriggered ? 'scope_creep_80pct_alert' : 'retainer_burn_recorded');

        return [
            'contract_version' => $validated['contract_version'],
            'burn_status' => $status,
            'total_drawn_cents' => $totalDrawnCents,
            'remaining_cap_cents' => $remainingCapCents,
            'overage_cents' => $overageCents,
            'burn_ratio_bps' => $burnRatioBps,
            'scope_creep_alert_triggered' => $scopeCreepAlertTriggered,
            'client_alert_dispatched' => $scopeCreepAlertTriggered,
            'unbilled_hours_cents' => $unbilledHoursCents,
            'burn_log_sha256' => hash('sha256', $tenantId . '|' . $validated['contract_id'] . '|' . $totalDrawnCents . '|' . $burnRatioBps . '|' . $unbilledHoursCents),
        ];
    }
}
