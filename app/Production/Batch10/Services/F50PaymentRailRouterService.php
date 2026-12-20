<?php

declare(strict_types=1);

namespace App\Production\Batch10\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Repositories\F50PaymentRailRouterRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F50: Smart Payment-Rail Router (Card -> ACH/UPI) — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - PCI-free tokenized checkout validation (rejects raw PAN/card_number/CVV/CVC with 400 PCI_RAW_CARD_DATA_FORBIDDEN)
 *  - Dynamic rail-steering & exact integer PSP fee savings (USD->ACH, INR->UPI, EUR->SEPA, GBP->Faster Payments)
 *  - 1-click buyer override rail support
 *  - [SES-2] deterministic fallback to default low-risk rail when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F50PaymentRailRouterService
{
    public const EVENT_TYPE = 'com.meridian.r20.smart_payment_rail_router_card_ach_upi.v1';
    public const SOURCE = '/api/v2/invoise_rj/payment-rail-router';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/smart-payment-rail-router-card-ach-upi';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const DEFAULT_STEER_THRESHOLD_CENTS = 200000;

    /** @var list<string> */
    private const ALLOWED_CURRENCIES = ['USD', 'INR', 'EUR', 'GBP'];

    /** @var list<string> */
    private const ALLOWED_RAILS = ['card', 'ach', 'upi', 'sepa', 'faster_payments'];

    /** @var list<string> */
    private const FORBIDDEN_PCI_FIELDS = ['card_number', 'pan', 'cvv', 'cvc'];

    public function __construct(
        private readonly F50PaymentRailRouterRepository $repository,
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
        $computed = $this->routePaymentRail($validated, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f50_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_default_rail' : 'routed',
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
                'selected_rail' => $computed['selected_rail'],
                'fee_savings_cents' => $computed['fee_savings_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Payment-rail routing record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Payment-rail routing record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->routePaymentRail($validated, $degraded);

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
            status: $degraded ? 'degraded_default_rail' : 'routed',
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
                'selected_rail' => $computed['selected_rail'],
                'fee_savings_cents' => $computed['fee_savings_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Payment-rail routing record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<mixed, mixed>  $data
     */
    private function assertNoRawCardFields(array $data): void
    {
        foreach ($data as $key => $value) {
            if (is_string($key) && in_array(strtolower($key), self::FORBIDDEN_PCI_FIELDS, true)) {
                throw new ProdFeatureException(
                    400,
                    'PCI_RAW_CARD_DATA_FORBIDDEN',
                    "Raw card field '{$key}' is forbidden; provide a tokenized payment_method_token instead.",
                    retryable: false,
                );
            }
            if (is_array($value)) {
                $this->assertNoRawCardFields($value);
            }
        }
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   invoice_id: string,
     *   currency: string,
     *   amount_cents: int,
     *   payment_method_token: string,
     *   steer_threshold_cents: int,
     *   buyer_override_rail: string|null
     * }
     */
    private function validatePayload(array $payload): array
    {
        $this->assertNoRawCardFields($payload);

        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $invoiceId = trim((string) ($payload['invoice_id'] ?? ''));
        if ($invoiceId === '') {
            throw new ProdFeatureException(400, 'INVALID_INVOICE_ID', 'invoice_id must be a non-empty string.', retryable: false);
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (! in_array($currency, self::ALLOWED_CURRENCIES, true)) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CURRENCY',
                'currency must be one of USD, INR, EUR, GBP.',
                retryable: false,
            );
        }

        $rawAmount = $payload['amount_cents'] ?? null;
        if (! is_int($rawAmount) && (! is_string($rawAmount) || ! ctype_digit($rawAmount))) {
            throw new ProdFeatureException(400, 'INVALID_AMOUNT_CENTS', 'amount_cents must be a positive integer.', retryable: false);
        }
        $amountCents = (int) $rawAmount;
        if ($amountCents <= 0) {
            throw new ProdFeatureException(400, 'INVALID_AMOUNT_CENTS', 'amount_cents must be greater than 0.', retryable: false);
        }

        $paymentMethodToken = trim((string) ($payload['payment_method_token'] ?? ''));
        if ($paymentMethodToken === '') {
            throw new ProdFeatureException(
                400,
                'MISSING_PAYMENT_METHOD_TOKEN',
                'payment_method_token must be a non-empty tokenized reference.',
                retryable: false,
            );
        }

        $rawThreshold = $payload['steer_threshold_cents'] ?? self::DEFAULT_STEER_THRESHOLD_CENTS;
        if (! is_int($rawThreshold) && (! is_string($rawThreshold) || ! ctype_digit($rawThreshold))) {
            throw new ProdFeatureException(400, 'INVALID_STEER_THRESHOLD', 'steer_threshold_cents must be a positive integer.', retryable: false);
        }
        $steerThresholdCents = (int) $rawThreshold;
        if ($steerThresholdCents <= 0) {
            throw new ProdFeatureException(400, 'INVALID_STEER_THRESHOLD', 'steer_threshold_cents must be greater than 0.', retryable: false);
        }

        $buyerOverrideRail = null;
        if (array_key_exists('buyer_override_rail', $payload) && $payload['buyer_override_rail'] !== null && $payload['buyer_override_rail'] !== '') {
            $candidate = strtolower(trim((string) $payload['buyer_override_rail']));
            if (! in_array($candidate, self::ALLOWED_RAILS, true)) {
                throw new ProdFeatureException(
                    400,
                    'UNSUPPORTED_RAIL',
                    'buyer_override_rail must be one of card, ach, upi, sepa, faster_payments.',
                    retryable: false,
                );
            }
            $buyerOverrideRail = $candidate;
        }

        return [
            'contract_version' => $contractVersion,
            'invoice_id' => $invoiceId,
            'currency' => $currency,
            'amount_cents' => $amountCents,
            'payment_method_token' => $paymentMethodToken,
            'steer_threshold_cents' => $steerThresholdCents,
            'buyer_override_rail' => $buyerOverrideRail,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   invoice_id: string,
     *   currency: string,
     *   amount_cents: int,
     *   payment_method_token: string,
     *   steer_threshold_cents: int,
     *   buyer_override_rail: string|null
     * }  $validated
     * @return array<string, mixed>
     */
    private function routePaymentRail(array $validated, bool $degraded): array
    {
        $amountCents = $validated['amount_cents'];
        $cardFeeCents = intdiv($amountCents * 290, 10000) + 30;
        $recommendedRail = $this->recommendedRailForCurrency($validated['currency']);
        $recommendedRailFeeCents = $this->feeForRail($recommendedRail, $amountCents, $cardFeeCents);

        if ($degraded) {
            $selectedRail = 'card';
            $steered = false;
            $buyerOverrideApplied = false;
            $routingReason = 'degraded_default_low_risk_rail';
        } elseif ($validated['buyer_override_rail'] !== null) {
            $selectedRail = $validated['buyer_override_rail'];
            $steered = $selectedRail !== 'card';
            $buyerOverrideApplied = true;
            $routingReason = 'buyer_one_click_override';
        } elseif ($amountCents >= $validated['steer_threshold_cents']) {
            $selectedRail = $recommendedRail;
            $steered = true;
            $buyerOverrideApplied = false;
            $routingReason = 'auto_steered_threshold_exceeded';
        } else {
            $selectedRail = 'card';
            $steered = false;
            $buyerOverrideApplied = false;
            $routingReason = 'below_steer_threshold';
        }

        $selectedRailFeeCents = $this->feeForRail($selectedRail, $amountCents, $cardFeeCents);
        $feeSavingsCents = max(0, $cardFeeCents - $selectedRailFeeCents);
        $savingsPct = $cardFeeCents > 0 ? round(($feeSavingsCents / $cardFeeCents) * 100, 2) : 0.0;

        return [
            'contract_version' => $validated['contract_version'],
            'invoice_id' => $validated['invoice_id'],
            'currency' => $validated['currency'],
            'amount_cents' => $amountCents,
            'steer_threshold_cents' => $validated['steer_threshold_cents'],
            'pci_tokenized_only' => true,
            'recommended_rail' => $recommendedRail,
            'recommended_rail_fee_cents' => $recommendedRailFeeCents,
            'selected_rail' => $selectedRail,
            'steered' => $steered,
            'buyer_override_applied' => $buyerOverrideApplied,
            'routing_reason' => $routingReason,
            'card_fee_cents' => $cardFeeCents,
            'selected_rail_fee_cents' => $selectedRailFeeCents,
            'fee_savings_cents' => $feeSavingsCents,
            'savings_pct' => $savingsPct,
            'degraded_fallback_used' => $degraded,
        ];
    }

    private function recommendedRailForCurrency(string $currency): string
    {
        return match ($currency) {
            'USD' => 'ach',
            'INR' => 'upi',
            'EUR' => 'sepa',
            'GBP' => 'faster_payments',
            default => 'card',
        };
    }

    private function feeForRail(string $rail, int $amountCents, int $cardFeeCents): int
    {
        return match ($rail) {
            'ach' => min(500, intdiv($amountCents * 80, 10000)),
            'upi' => 0,
            'sepa' => 35,
            'faster_payments' => 25,
            default => $cardFeeCents,
        };
    }
}
