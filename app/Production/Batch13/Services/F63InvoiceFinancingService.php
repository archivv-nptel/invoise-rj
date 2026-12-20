<?php

declare(strict_types=1);

namespace App\Production\Batch13\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch13\Repositories\F63InvoiceFinancingRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F63: Embedded Invoice-Financing API Bridge — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Consent-gated factoring validation (merchant_consent_granted MUST be true -> 400 FINANCING_CONSENT_REQUIRED)
 *  - Partner-underwritten risk triage (partner_underwritten = true, platform_default_liability_cents = 0)
 *  - 24h instant payout integer-cent math with underwriting_sha256 digest
 *  - [SES-2] deterministic fallback when tenant degrades: queues for manual partner underwriting
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F63InvoiceFinancingService
{
    public const EVENT_TYPE = 'com.meridian.r20.embedded_invoice_financing_api_bridge.v1';
    public const SOURCE = '/api/v2/invoise_rj/embedded-invoice-financing-api-bridge';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const MIN_CREDIT_SCORE = 300;
    private const MAX_CREDIT_SCORE = 850;
    private const APPROVAL_CREDIT_THRESHOLD = 580;
    private const MIN_NET_TERMS_DAYS = 15;
    private const MAX_NET_TERMS_DAYS = 120;
    private const MIN_ADVANCE_RATE_BPS = 5000;
    private const MAX_ADVANCE_RATE_BPS = 9500;
    private const MIN_PARTNER_FEE_BPS = 50;
    private const MAX_PARTNER_FEE_BPS = 1000;
    private const PAYOUT_SLA_HOURS = 24;
    private const SLA_TARGET_MS = 120_000;

    public function __construct(
        private readonly F63InvoiceFinancingRepository $repository,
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
        $computed = $this->computeFinancingDecision($validated, $principal->tenantId, $degraded, $startedAt);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f63_' . bin2hex(random_bytes(10));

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
                'invoice_id' => $validated['invoice_id'],
                'partner_id' => $validated['partner_id'],
                'approved' => $computed['approved'],
                'net_instant_payout_cents' => $computed['net_instant_payout_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Invoice financing record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Invoice financing record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeFinancingDecision($validated, $principal->tenantId, $degraded, $startedAt);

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
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Invoice financing record not found.', retryable: false);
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
     *   buyer_entity_id: string,
     *   partner_id: string,
     *   currency: string,
     *   invoice_amount_cents: int,
     *   net_terms_days: int,
     *   buyer_credit_score: int,
     *   advance_rate_bps: int,
     *   partner_fee_bps: int,
     *   merchant_consent_granted: bool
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

        $rawConsent = $payload['merchant_consent_granted'] ?? null;
        $consentGranted = $rawConsent === true || $rawConsent === 1 || $rawConsent === '1' || $rawConsent === 'true';
        if (! $consentGranted) {
            throw new ProdFeatureException(
                400,
                'FINANCING_CONSENT_REQUIRED',
                'merchant_consent_granted must be true before submitting an invoice for factoring.',
                retryable: false,
            );
        }

        $invoiceId = trim((string) ($payload['invoice_id'] ?? ''));
        $buyerEntityId = trim((string) ($payload['buyer_entity_id'] ?? ''));
        $partnerId = trim((string) ($payload['partner_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));

        if ($invoiceId === '' || $buyerEntityId === '' || $partnerId === '' || ! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(
                400,
                'INVALID_FINANCING_PAYLOAD',
                'invoice_id, buyer_entity_id, partner_id, and 3-letter ISO currency are required.',
                retryable: false,
            );
        }

        $invoiceAmountCents = isset($payload['invoice_amount_cents']) && is_numeric($payload['invoice_amount_cents'])
            ? (int) $payload['invoice_amount_cents']
            : 0;
        if ($invoiceAmountCents <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_INVOICE_AMOUNT',
                'invoice_amount_cents must be an integer greater than 0.',
                retryable: false,
            );
        }

        $netTermsDays = isset($payload['net_terms_days']) && is_numeric($payload['net_terms_days'])
            ? (int) $payload['net_terms_days']
            : 0;
        if ($netTermsDays < self::MIN_NET_TERMS_DAYS || $netTermsDays > self::MAX_NET_TERMS_DAYS) {
            throw new ProdFeatureException(
                400,
                'INVALID_NET_TERMS_DAYS',
                'net_terms_days must be between 15 and 120.',
                retryable: false,
            );
        }

        $buyerCreditScore = isset($payload['buyer_credit_score']) && is_numeric($payload['buyer_credit_score'])
            ? (int) $payload['buyer_credit_score']
            : 0;
        if ($buyerCreditScore < self::MIN_CREDIT_SCORE || $buyerCreditScore > self::MAX_CREDIT_SCORE) {
            throw new ProdFeatureException(
                400,
                'INVALID_BUYER_CREDIT_SCORE',
                'buyer_credit_score must be between 300 and 850.',
                retryable: false,
            );
        }

        $advanceRateBps = isset($payload['advance_rate_bps']) && is_numeric($payload['advance_rate_bps'])
            ? (int) $payload['advance_rate_bps']
            : 0;
        if ($advanceRateBps < self::MIN_ADVANCE_RATE_BPS || $advanceRateBps > self::MAX_ADVANCE_RATE_BPS) {
            throw new ProdFeatureException(
                400,
                'INVALID_ADVANCE_RATE_BPS',
                'advance_rate_bps must be between 5000 and 9500.',
                retryable: false,
            );
        }

        $partnerFeeBps = isset($payload['partner_fee_bps']) && is_numeric($payload['partner_fee_bps'])
            ? (int) $payload['partner_fee_bps']
            : 0;
        if ($partnerFeeBps < self::MIN_PARTNER_FEE_BPS || $partnerFeeBps > self::MAX_PARTNER_FEE_BPS) {
            throw new ProdFeatureException(
                400,
                'INVALID_PARTNER_FEE_BPS',
                'partner_fee_bps must be between 50 and 1000.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'invoice_id' => $invoiceId,
            'buyer_entity_id' => $buyerEntityId,
            'partner_id' => $partnerId,
            'currency' => $currency,
            'invoice_amount_cents' => $invoiceAmountCents,
            'net_terms_days' => $netTermsDays,
            'buyer_credit_score' => $buyerCreditScore,
            'advance_rate_bps' => $advanceRateBps,
            'partner_fee_bps' => $partnerFeeBps,
            'merchant_consent_granted' => true,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   invoice_id: string,
     *   buyer_entity_id: string,
     *   partner_id: string,
     *   currency: string,
     *   invoice_amount_cents: int,
     *   net_terms_days: int,
     *   buyer_credit_score: int,
     *   advance_rate_bps: int,
     *   partner_fee_bps: int,
     *   merchant_consent_granted: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeFinancingDecision(
        array $validated,
        string $tenantId,
        bool $degraded,
        int $startedAt,
    ): array {
        $invoiceAmountCents = $validated['invoice_amount_cents'];
        $advanceRateBps = $validated['advance_rate_bps'];
        $partnerFeeBps = $validated['partner_fee_bps'];
        $creditScore = $validated['buyer_credit_score'];

        if ($degraded) {
            $status = 'degraded_manual_underwriting';
            $approved = false;
            $advanceCents = 0;
            $partnerFeeCents = 0;
            $netInstantPayoutCents = 0;
            $reserveHoldbackCents = $invoiceAmountCents;
            $payoutSlaHours = null;
        } elseif ($creditScore < self::APPROVAL_CREDIT_THRESHOLD) {
            $status = 'declined_credit_risk';
            $approved = false;
            $advanceCents = 0;
            $partnerFeeCents = 0;
            $netInstantPayoutCents = 0;
            $reserveHoldbackCents = $invoiceAmountCents;
            $payoutSlaHours = null;
        } else {
            $status = 'approved_24h_payout';
            $approved = true;
            $advanceCents = intdiv($invoiceAmountCents * $advanceRateBps, 10000);
            $partnerFeeCents = intdiv($invoiceAmountCents * $partnerFeeBps + 5000, 10000);
            $netInstantPayoutCents = $advanceCents - $partnerFeeCents;
            $reserveHoldbackCents = $invoiceAmountCents - $advanceCents;
            $payoutSlaHours = self::PAYOUT_SLA_HOURS;
        }

        $underwritingSha256 = hash(
            'sha256',
            implode('|', [
                $tenantId,
                $validated['invoice_id'],
                $validated['buyer_entity_id'],
                $validated['partner_id'],
                $validated['currency'],
                (string) $invoiceAmountCents,
                (string) $validated['net_terms_days'],
                (string) $creditScore,
                (string) $advanceRateBps,
                (string) $partnerFeeBps,
                $status,
                (string) $netInstantPayoutCents,
            ]),
        );

        $elapsedMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return [
            'contract_version' => $validated['contract_version'],
            'status' => $status,
            'approved' => $approved,
            'invoice_id' => $validated['invoice_id'],
            'buyer_entity_id' => $validated['buyer_entity_id'],
            'partner_id' => $validated['partner_id'],
            'currency' => $validated['currency'],
            'invoice_amount_cents' => $invoiceAmountCents,
            'net_terms_days' => $validated['net_terms_days'],
            'buyer_credit_score' => $creditScore,
            'advance_rate_bps' => $advanceRateBps,
            'partner_fee_bps' => $partnerFeeBps,
            'merchant_consent_granted' => true,
            'partner_underwritten' => true,
            'platform_default_liability_cents' => 0,
            'advance_cents' => $advanceCents,
            'partner_fee_cents' => $partnerFeeCents,
            'net_instant_payout_cents' => $netInstantPayoutCents,
            'reserve_holdback_cents' => $reserveHoldbackCents,
            'payout_sla_hours' => $payoutSlaHours,
            'underwriting_sha256' => $underwritingSha256,
            'degraded_fallback_used' => $degraded,
            'sla' => [
                'target_ms' => self::SLA_TARGET_MS,
                'measured_ms' => $elapsedMs,
                'sla_met' => $elapsedMs <= self::SLA_TARGET_MS,
            ],
        ];
    }
}
