<?php

declare(strict_types=1);

namespace App\Production\Batch15\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Repositories\F74CreditLimitRiskRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F74: Credit-Limit & Net-30/60 Risk Enforcement — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Credit exposure & finance override validation (rejects override without actor ID)
 *  - Real-time AR exposure gate with VIP grace buffer (0..2500 bps, default 1000 bps)
 *  - Deterministic finance override logging when authorized
 *  - [SES-2] deterministic fallback when tenant degrades: conservative credit hold if projected > credit_limit
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F74CreditLimitRiskService
{
    public const EVENT_TYPE = 'com.meridian.r20.credit_limit_net_30_60_risk_enforcement.v1';
    public const SOURCE = '/api/v2/invoise_rj/credit-limit-risk';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/credit-limit-net-30-60-risk-enforcement';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /** @var list<string> */
    private const ALLOWED_PAYMENT_TERMS = ['net_30', 'net_60', 'net_90'];

    public function __construct(
        private readonly F74CreditLimitRiskRepository $repository,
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
        $computed = $this->evaluateCreditRisk($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f74_' . bin2hex(random_bytes(10));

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
                'account_id' => $validated['account_id'],
                'projected_exposure_cents' => $computed['projected_exposure_cents'],
                'order_allowed' => $computed['order_allowed'],
                'hold_alert_triggered' => $computed['hold_alert_triggered'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Credit-limit risk record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Credit-limit risk record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->evaluateCreditRisk($validated, $principal->tenantId, $degraded);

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
                'order_allowed' => $computed['order_allowed'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Credit-limit risk record not found.', retryable: false);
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
     *   account_id: string,
     *   currency: string,
     *   payment_terms: string,
     *   credit_limit_cents: int,
     *   current_ar_exposure_cents: int,
     *   pending_order_cents: int,
     *   is_vip: bool,
     *   vip_grace_buffer_bps: int,
     *   finance_override_approved: bool,
     *   finance_override_actor_id: string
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

        $accountId = trim((string) ($payload['account_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $paymentTerms = strtolower(trim((string) ($payload['payment_terms'] ?? '')));

        if ($accountId === '' || ! preg_match('/^[A-Z]{3}$/', $currency) || ! in_array($paymentTerms, self::ALLOWED_PAYMENT_TERMS, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_CREDIT_RISK_INPUT',
                'account_id, 3-letter ISO currency, and payment_terms (net_30|net_60|net_90) are required.',
                retryable: false,
            );
        }

        if (! isset($payload['credit_limit_cents']) || ! is_numeric($payload['credit_limit_cents']) || (int) $payload['credit_limit_cents'] <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_CREDIT_RISK_INPUT',
                'credit_limit_cents must be an integer > 0.',
                retryable: false,
            );
        }
        $creditLimitCents = (int) $payload['credit_limit_cents'];

        if (! isset($payload['current_ar_exposure_cents']) || ! is_numeric($payload['current_ar_exposure_cents']) || (int) $payload['current_ar_exposure_cents'] < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_CREDIT_RISK_INPUT',
                'current_ar_exposure_cents must be an integer >= 0.',
                retryable: false,
            );
        }
        $currentArExposureCents = (int) $payload['current_ar_exposure_cents'];

        if (! isset($payload['pending_order_cents']) || ! is_numeric($payload['pending_order_cents']) || (int) $payload['pending_order_cents'] <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_CREDIT_RISK_INPUT',
                'pending_order_cents must be an integer > 0.',
                retryable: false,
            );
        }
        $pendingOrderCents = (int) $payload['pending_order_cents'];

        $isVip = filter_var($payload['is_vip'] ?? false, FILTER_VALIDATE_BOOLEAN);

        if (array_key_exists('vip_grace_buffer_bps', $payload) && $payload['vip_grace_buffer_bps'] !== null) {
            if (! is_numeric($payload['vip_grace_buffer_bps'])) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_CREDIT_RISK_INPUT',
                    'vip_grace_buffer_bps must be an integer between 0 and 2500.',
                    retryable: false,
                );
            }
            $vipGraceBufferBps = (int) $payload['vip_grace_buffer_bps'];
        } else {
            $vipGraceBufferBps = 1000;
        }

        if ($vipGraceBufferBps < 0 || $vipGraceBufferBps > 2500) {
            throw new ProdFeatureException(
                400,
                'INVALID_CREDIT_RISK_INPUT',
                'vip_grace_buffer_bps must be between 0 and 2500.',
                retryable: false,
            );
        }

        $financeOverrideApproved = filter_var($payload['finance_override_approved'] ?? false, FILTER_VALIDATE_BOOLEAN);
        $financeOverrideActorId = trim((string) ($payload['finance_override_actor_id'] ?? ''));

        if ($financeOverrideApproved && $financeOverrideActorId === '') {
            throw new ProdFeatureException(
                400,
                'FINANCE_OVERRIDE_ACTOR_REQUIRED',
                'finance_override_actor_id is required when finance_override_approved is true.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'account_id' => $accountId,
            'currency' => $currency,
            'payment_terms' => $paymentTerms,
            'credit_limit_cents' => $creditLimitCents,
            'current_ar_exposure_cents' => $currentArExposureCents,
            'pending_order_cents' => $pendingOrderCents,
            'is_vip' => $isVip,
            'vip_grace_buffer_bps' => $vipGraceBufferBps,
            'finance_override_approved' => $financeOverrideApproved,
            'finance_override_actor_id' => $financeOverrideActorId,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   account_id: string,
     *   currency: string,
     *   payment_terms: string,
     *   credit_limit_cents: int,
     *   current_ar_exposure_cents: int,
     *   pending_order_cents: int,
     *   is_vip: bool,
     *   vip_grace_buffer_bps: int,
     *   finance_override_approved: bool,
     *   finance_override_actor_id: string
     * }  $validated
     * @return array<string, mixed>
     */
    private function evaluateCreditRisk(array $validated, string $tenantId, bool $degraded): array
    {
        $creditLimitCents = $validated['credit_limit_cents'];
        $currentArExposureCents = $validated['current_ar_exposure_cents'];
        $pendingOrderCents = $validated['pending_order_cents'];
        $isVip = $validated['is_vip'];
        $vipGraceBufferBps = $validated['vip_grace_buffer_bps'];
        $financeOverrideApproved = $validated['finance_override_approved'];

        $projectedExposureCents = $currentArExposureCents + $pendingOrderCents;
        $graceBufferCents = $isVip ? intdiv($creditLimitCents * $vipGraceBufferBps, 10000) : 0;
        $effectiveCapCents = $creditLimitCents + $graceBufferCents;
        $utilizationBps = intdiv($projectedExposureCents * 10000, $creditLimitCents);

        $orderAllowed = false;
        $holdAlertTriggered = false;
        $vipGraceApplied = false;
        $financeOverrideLogged = false;

        if ($projectedExposureCents <= $creditLimitCents) {
            $orderAllowed = true;
            $holdAlertTriggered = false;
            $status = 'within_credit_limit';
        } elseif ($degraded) {
            $orderAllowed = false;
            $holdAlertTriggered = true;
            $status = 'degraded_conservative_credit_hold';
        } elseif ($isVip && $projectedExposureCents <= $effectiveCapCents) {
            $orderAllowed = true;
            $holdAlertTriggered = true;
            $vipGraceApplied = true;
            $status = 'vip_grace_buffer_applied';
        } elseif ($financeOverrideApproved) {
            $orderAllowed = true;
            $holdAlertTriggered = true;
            $financeOverrideLogged = true;
            $status = 'finance_override_approved';
        } else {
            $orderAllowed = false;
            $holdAlertTriggered = true;
            $status = 'credit_hold_blocked';
        }

        return [
            'contract_version' => $validated['contract_version'],
            'status' => $status,
            'account_id' => $validated['account_id'],
            'currency' => $validated['currency'],
            'payment_terms' => $validated['payment_terms'],
            'credit_limit_cents' => $creditLimitCents,
            'current_ar_exposure_cents' => $currentArExposureCents,
            'pending_order_cents' => $pendingOrderCents,
            'projected_exposure_cents' => $projectedExposureCents,
            'grace_buffer_cents' => $graceBufferCents,
            'effective_cap_cents' => $effectiveCapCents,
            'utilization_bps' => $utilizationBps,
            'is_vip' => $isVip,
            'vip_grace_buffer_bps' => $vipGraceBufferBps,
            'vip_grace_applied' => $vipGraceApplied,
            'finance_override_approved' => $financeOverrideApproved,
            'finance_override_actor_id' => $validated['finance_override_actor_id'],
            'finance_override_logged' => $financeOverrideLogged,
            'order_allowed' => $orderAllowed,
            'hold_alert_triggered' => $holdAlertTriggered,
            'degraded_fallback_used' => $degraded,
            'risk_audit_sha256' => hash(
                'sha256',
                $tenantId . '|' . $validated['account_id'] . '|' . $projectedExposureCents . '|' . $status . '|' . ($degraded ? '1' : '0'),
            ),
        ];
    }
}
