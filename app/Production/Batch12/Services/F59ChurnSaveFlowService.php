<?php

declare(strict_types=1);

namespace App\Production\Batch12\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Repositories\F59ChurnSaveFlowRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F59: Churn-Save Pause & Downgrade Flow Engine — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - FTC Click-to-Cancel anti-dark-pattern guard (one_click_exit_available must be true -> 400 FTC_CLICK_TO_CANCEL_VIOLATION)
 *  - Deterministic deflection offer & retained MRR calculation per cancel_reason and buyer_action
 *  - [SES-2] deterministic fallback when tenant degrades: bypasses offer rules for immediate 1-click cancel
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F59ChurnSaveFlowService
{
    public const EVENT_TYPE = 'com.meridian.r20.churn_save_pause_downgrade_flow_engine.v1';
    public const SOURCE = '/api/v2/invoise_rj/churn-save-flow';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /**
     * @var list<string>
     */
    private const ALLOWED_CANCEL_REASONS = [
        'too_expensive',
        'seasonal_pause',
        'missing_feature',
        'switching_competitor',
    ];

    /**
     * @var list<string>
     */
    private const ALLOWED_BUYER_ACTIONS = [
        'present_offer',
        'accept_offer',
        'one_click_cancel',
    ];

    public function __construct(
        private readonly F59ChurnSaveFlowRepository $repository,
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
        $computed = $this->computeFlowOutcome($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f59_' . bin2hex(random_bytes(10));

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
                'subscription_id' => $validated['subscription_id'],
                'offer_type' => $computed['offer_type'],
                'deflected' => $computed['deflected'],
                'retained_mrr_cents' => $computed['retained_mrr_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Churn-save flow record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Churn-save flow record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeFlowOutcome($validated, $principal->tenantId, $degraded);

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
                'deflected' => $computed['deflected'],
                'retained_mrr_cents' => $computed['retained_mrr_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Churn-save flow record not found.', retryable: false);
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
     *   customer_id: string,
     *   current_mrr_cents: int,
     *   currency: string,
     *   cancel_reason: string,
     *   buyer_action: string,
     *   one_click_exit_available: bool
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $subscriptionId = trim((string) ($payload['subscription_id'] ?? ''));
        $customerId = trim((string) ($payload['customer_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $currentMrrCents = isset($payload['current_mrr_cents']) && is_numeric($payload['current_mrr_cents'])
            ? (int) $payload['current_mrr_cents']
            : 0;
        $cancelReason = strtolower(trim((string) ($payload['cancel_reason'] ?? '')));
        $buyerAction = strtolower(trim((string) ($payload['buyer_action'] ?? '')));
        $oneClickExitAvailable = (bool) ($payload['one_click_exit_available'] ?? false);

        if ($subscriptionId === '' || $customerId === '' || ! preg_match('/^[A-Z]{3}$/', $currency) || $currentMrrCents <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_CHURN_SAVE_PAYLOAD',
                'subscription_id, customer_id, 3-letter currency, and current_mrr_cents > 0 are required.',
                retryable: false,
            );
        }

        if (! in_array($cancelReason, self::ALLOWED_CANCEL_REASONS, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_CANCEL_REASON',
                'cancel_reason must be one of: ' . implode(', ', self::ALLOWED_CANCEL_REASONS) . '.',
                retryable: false,
            );
        }

        if (! in_array($buyerAction, self::ALLOWED_BUYER_ACTIONS, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_BUYER_ACTION',
                'buyer_action must be one of: ' . implode(', ', self::ALLOWED_BUYER_ACTIONS) . '.',
                retryable: false,
            );
        }

        if (! $oneClickExitAvailable) {
            throw new ProdFeatureException(
                400,
                'FTC_CLICK_TO_CANCEL_VIOLATION',
                'one_click_exit_available must be true to satisfy FTC Click-to-Cancel anti-dark-pattern rules.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'subscription_id' => $subscriptionId,
            'customer_id' => $customerId,
            'current_mrr_cents' => $currentMrrCents,
            'currency' => $currency,
            'cancel_reason' => $cancelReason,
            'buyer_action' => $buyerAction,
            'one_click_exit_available' => true,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   subscription_id: string,
     *   customer_id: string,
     *   current_mrr_cents: int,
     *   currency: string,
     *   cancel_reason: string,
     *   buyer_action: string,
     *   one_click_exit_available: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeFlowOutcome(array $validated, string $tenantId, bool $degraded): array
    {
        $currentMrrCents = $validated['current_mrr_cents'];

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'status' => 'degraded_direct_cancel_safe',
                'offer_type' => 'none',
                'discount_bps' => 0,
                'pause_days' => 0,
                'deflected' => false,
                'retained_mrr_cents' => 0,
                'one_click_exit_available' => true,
                'degraded_fallback_used' => true,
                'flow_audit_sha256' => hash(
                    'sha256',
                    $tenantId . '|' . $validated['subscription_id'] . '|degraded_direct_cancel_safe|0',
                ),
            ];
        }

        $offer = match ($validated['cancel_reason']) {
            'too_expensive' => [
                'offer_type' => 'discount_30pct_3m',
                'discount_bps' => 3000,
                'pause_days' => 0,
                'retained_mrr_cents' => intdiv($currentMrrCents * 7000, 10000),
            ],
            'seasonal_pause' => [
                'offer_type' => 'pause_60_days',
                'discount_bps' => 0,
                'pause_days' => 60,
                'retained_mrr_cents' => $currentMrrCents,
            ],
            'missing_feature' => [
                'offer_type' => 'downgrade_starter',
                'discount_bps' => 5000,
                'pause_days' => 0,
                'retained_mrr_cents' => intdiv($currentMrrCents * 5000, 10000),
            ],
            default => [
                'offer_type' => 'discount_25pct_6m',
                'discount_bps' => 2500,
                'pause_days' => 0,
                'retained_mrr_cents' => intdiv($currentMrrCents * 7500, 10000),
            ],
        };

        $status = match ($validated['buyer_action']) {
            'one_click_cancel' => 'cancelled_immediate',
            'accept_offer' => 'deflected_saved',
            default => 'offer_presented',
        };
        $deflected = $validated['buyer_action'] === 'accept_offer';
        $retainedMrrCents = $validated['buyer_action'] === 'one_click_cancel'
            ? 0
            : $offer['retained_mrr_cents'];

        return [
            'contract_version' => $validated['contract_version'],
            'status' => $status,
            'offer_type' => $offer['offer_type'],
            'discount_bps' => $offer['discount_bps'],
            'pause_days' => $offer['pause_days'],
            'deflected' => $deflected,
            'retained_mrr_cents' => $retainedMrrCents,
            'one_click_exit_available' => true,
            'degraded_fallback_used' => false,
            'flow_audit_sha256' => hash(
                'sha256',
                $tenantId
                    . '|' . $validated['subscription_id']
                    . '|' . $validated['cancel_reason']
                    . '|' . $validated['buyer_action']
                    . '|' . $offer['offer_type']
                    . '|' . $retainedMrrCents,
            ),
        ];
    }
}
