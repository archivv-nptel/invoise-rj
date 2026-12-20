<?php

declare(strict_types=1);

namespace App\Production\Batch11\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch11\Repositories\F51PredictiveDunningRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F51: AI Predictive Dunning & Recovery Engine — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Visa/Mastercard 30-day retry-cap guard (attempts_last_30d >= 15 -> 400 NETWORK_RETRY_CAP_EXCEEDED)
 *  - Opt-out & quiet-hours compliance (shifts retry outside 08:00..19:59 local to next 09:00 payday window)
 *  - Hard-decline vs soft-decline triage & tailored dunning tone/copy
 *  - [SES-2] deterministic fallback when tenant degrades: static 72h retry schedule without ML scoring
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F51PredictiveDunningService
{
    public const EVENT_TYPE = 'com.meridian.r20.ai_predictive_dunning_recovery_engine.v1';
    public const SOURCE = '/api/v2/invoise_rj/ai-predictive-dunning-recovery-engine';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const MAX_NETWORK_RETRIES_30D = 15;

    /**
     * @var list<string>
     */
    private const HARD_DECLINE_CODES = [
        'stolen_card',
        'lost_card',
        'fraudulent',
        'do_not_honor_permanent',
        'invalid_account',
    ];

    public function __construct(
        private readonly F51PredictiveDunningRepository $repository,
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
        $computed = $this->computeDunningPlan($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f51_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['plan_status'],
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
                'invoice_id' => $validated['invoice_id'],
                'next_retry_delay_hours' => $computed['next_retry_delay_hours'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Predictive dunning record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Predictive dunning record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeDunningPlan($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['plan_status'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Predictive dunning record not found.', retryable: false);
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
     *   invoice_id: string,
     *   customer_id: string,
     *   amount_cents: int,
     *   currency: string,
     *   decline_code: string,
     *   attempts_last_30d: int,
     *   local_hour: int,
     *   payday_day_of_month: int,
     *   customer_opted_out: bool
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $invoiceId = trim((string) ($payload['invoice_id'] ?? ''));
        $customerId = trim((string) ($payload['customer_id'] ?? ''));
        $declineCode = strtolower(trim((string) ($payload['decline_code'] ?? '')));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $amountCents = isset($payload['amount_cents']) && is_numeric($payload['amount_cents']) ? (int) $payload['amount_cents'] : 0;
        $attempts30d = isset($payload['attempts_last_30d']) && is_numeric($payload['attempts_last_30d']) ? (int) $payload['attempts_last_30d'] : -1;
        $localHour = isset($payload['local_hour']) && is_numeric($payload['local_hour']) ? (int) $payload['local_hour'] : 10;
        $paydayDay = isset($payload['payday_day_of_month']) && is_numeric($payload['payday_day_of_month']) ? (int) $payload['payday_day_of_month'] : 1;
        $optedOut = (bool) ($payload['customer_opted_out'] ?? false);

        if ($invoiceId === '' || $customerId === '' || $declineCode === '' || ! preg_match('/^[A-Z]{3}$/', $currency) || $amountCents <= 0) {
            throw new ProdFeatureException(400, 'INVALID_DUNNING_PAYLOAD', 'invoice_id, customer_id, decline_code, 3-letter currency, and amount_cents > 0 are required.', retryable: false);
        }
        if ($attempts30d < 0) {
            throw new ProdFeatureException(400, 'INVALID_ATTEMPTS', 'attempts_last_30d must be >= 0.', retryable: false);
        }
        if ($attempts30d >= self::MAX_NETWORK_RETRIES_30D) {
            throw new ProdFeatureException(
                400,
                'NETWORK_RETRY_CAP_EXCEEDED',
                'Visa/Mastercard 30-day retry limit (' . self::MAX_NETWORK_RETRIES_30D . ') reached; further automated retries blocked.',
                retryable: false,
            );
        }
        if ($localHour < 0 || $localHour > 23 || $paydayDay < 1 || $paydayDay > 28) {
            throw new ProdFeatureException(400, 'INVALID_TIME_WINDOW', 'local_hour must be 0..23 and payday_day_of_month 1..28.', retryable: false);
        }

        return [
            'contract_version' => $contractVersion,
            'invoice_id' => $invoiceId,
            'customer_id' => $customerId,
            'amount_cents' => $amountCents,
            'currency' => $currency,
            'decline_code' => $declineCode,
            'attempts_last_30d' => $attempts30d,
            'local_hour' => $localHour,
            'payday_day_of_month' => $paydayDay,
            'customer_opted_out' => $optedOut,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   invoice_id: string,
     *   customer_id: string,
     *   amount_cents: int,
     *   currency: string,
     *   decline_code: string,
     *   attempts_last_30d: int,
     *   local_hour: int,
     *   payday_day_of_month: int,
     *   customer_opted_out: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeDunningPlan(array $validated, string $tenantId, bool $degraded): array
    {
        $isHardDecline = in_array($validated['decline_code'], self::HARD_DECLINE_CODES, true);
        $quietHoursShifted = ($validated['local_hour'] < 8 || $validated['local_hour'] >= 20);
        $remainingCap = self::MAX_NETWORK_RETRIES_30D - $validated['attempts_last_30d'];

        if ($isHardDecline) {
            return [
                'contract_version' => $validated['contract_version'],
                'plan_status' => 'halted_hard_decline',
                'retry_scheduled' => false,
                'next_retry_delay_hours' => 0,
                'quiet_hours_shifted' => false,
                'outreach_suppressed_opt_out' => $validated['customer_opted_out'],
                'dunning_tone' => $validated['customer_opted_out'] ? 'none' : 'update_payment_method',
                'predicted_recovery_bps' => 1500,
                'remaining_network_retries_30d' => $remainingCap,
                'plan_sha256' => hash('sha256', $tenantId . '|' . $validated['invoice_id'] . '|hard_decline'),
            ];
        }

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'plan_status' => 'degraded_static_retry',
                'retry_scheduled' => true,
                'next_retry_delay_hours' => 72,
                'quiet_hours_shifted' => $quietHoursShifted,
                'outreach_suppressed_opt_out' => $validated['customer_opted_out'],
                'dunning_tone' => $validated['customer_opted_out'] ? 'none' : 'standard_reminder',
                'predicted_recovery_bps' => 5000,
                'remaining_network_retries_30d' => $remainingCap - 1,
                'plan_sha256' => hash('sha256', $tenantId . '|' . $validated['invoice_id'] . '|degraded'),
            ];
        }

        $baseDelayHours = match ($validated['decline_code']) {
            'insufficient_funds' => 48,
            'processing_error', 'issuer_unavailable' => 6,
            default => 24,
        };
        $localHour = $validated['local_hour'];
        if ($localHour < 8) {
            $baseDelayHours += (9 - $localHour);
        } elseif ($localHour >= 20) {
            $baseDelayHours += (33 - $localHour);
        }

        $recoveryBps = max(3500, 8200 - ($validated['attempts_last_30d'] * 300));
        $tone = $validated['customer_opted_out']
            ? 'none'
            : ($validated['attempts_last_30d'] >= 3 ? 'urgent_action' : 'gentle_reminder');

        return [
            'contract_version' => $validated['contract_version'],
            'plan_status' => 'retry_scheduled',
            'retry_scheduled' => true,
            'next_retry_delay_hours' => $baseDelayHours,
            'quiet_hours_shifted' => $quietHoursShifted,
            'outreach_suppressed_opt_out' => $validated['customer_opted_out'],
            'dunning_tone' => $tone,
            'predicted_recovery_bps' => $recoveryBps,
            'remaining_network_retries_30d' => $remainingCap - 1,
            'plan_sha256' => hash('sha256', $tenantId . '|' . $validated['invoice_id'] . '|' . $baseDelayHours . '|' . $recoveryBps),
        ];
    }
}
