<?php

declare(strict_types=1);

namespace App\Production\Batch15\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Repositories\F71HyperLocalPaymentRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F71: Hyper-Local Payment-Method Auto-Selector — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Geo-IP checkout auto-selection (IN -> upi, BR -> pix, NL -> ideal, DE/FR/ES/IT/EU -> sepa_debit, GB -> faster_payments, US -> card)
 *  - Local mandate consent enforcement (400 LOCAL_MANDATE_CONSENT_REQUIRED)
 *  - Async-rail pending-settlement UX indicator (sepa_debit / ach -> pending_settlement_ux = true)
 *  - Expected non-US conversion lift tracking (+22% / 2200 bps)
 *  - [SES-2] deterministic fallback when tenant degrades: card-only checkout fallback
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F71HyperLocalPaymentService
{
    public const EVENT_TYPE = 'com.meridian.r20.hyper_local_payment_method_auto_selector.v1';
    public const SOURCE = '/api/v2/invoise_rj/hyper-local-payment-method-auto-selector';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /** @var array<string, array{rail: string, async: bool, lift_bps: int, currency: string}> */
    private const COUNTRY_RAILS = [
        'IN' => ['rail' => 'upi', 'async' => false, 'lift_bps' => 2200, 'currency' => 'INR'],
        'BR' => ['rail' => 'pix', 'async' => false, 'lift_bps' => 2200, 'currency' => 'BRL'],
        'NL' => ['rail' => 'ideal', 'async' => false, 'lift_bps' => 2100, 'currency' => 'EUR'],
        'DE' => ['rail' => 'sepa_debit', 'async' => true, 'lift_bps' => 2000, 'currency' => 'EUR'],
        'FR' => ['rail' => 'sepa_debit', 'async' => true, 'lift_bps' => 2000, 'currency' => 'EUR'],
        'ES' => ['rail' => 'sepa_debit', 'async' => true, 'lift_bps' => 2000, 'currency' => 'EUR'],
        'IT' => ['rail' => 'sepa_debit', 'async' => true, 'lift_bps' => 2000, 'currency' => 'EUR'],
        'EU' => ['rail' => 'sepa_debit', 'async' => true, 'lift_bps' => 2000, 'currency' => 'EUR'],
        'GB' => ['rail' => 'faster_payments', 'async' => false, 'lift_bps' => 1800, 'currency' => 'GBP'],
        'US' => ['rail' => 'card', 'async' => false, 'lift_bps' => 0, 'currency' => 'USD'],
    ];

    public function __construct(
        private readonly F71HyperLocalPaymentRepository $repository,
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
        $computed = $this->selectRail($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f71_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['selection_status'],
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
                'checkout_session_id' => $validated['checkout_session_id'],
                'selected_rail' => $computed['selected_rail'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Hyper-local payment selection record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Hyper-local payment selection record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->selectRail($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['selection_status'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Hyper-local payment selection record not found.', retryable: false);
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
     *   checkout_session_id: string,
     *   geo_country_code: string,
     *   currency: string,
     *   amount_cents: int,
     *   local_mandate_consent: bool
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $sessionId = trim((string) ($payload['checkout_session_id'] ?? ''));
        $country = strtoupper(trim((string) ($payload['geo_country_code'] ?? '')));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $amountCents = isset($payload['amount_cents']) && is_numeric($payload['amount_cents']) ? (int) $payload['amount_cents'] : 0;
        $consent = (bool) ($payload['local_mandate_consent'] ?? false);

        if ($sessionId === '' || ! preg_match('/^[A-Z]{2}$/', $country) || ! preg_match('/^[A-Z]{3}$/', $currency) || $amountCents <= 0) {
            throw new ProdFeatureException(400, 'INVALID_CHECKOUT_INPUT', 'checkout_session_id, 2-letter geo_country_code, 3-letter currency, and amount_cents > 0 are required.', retryable: false);
        }

        if (! $consent) {
            throw new ProdFeatureException(400, 'LOCAL_MANDATE_CONSENT_REQUIRED', 'Buyer local mandate consent is required before activating local payment rails.', retryable: false);
        }

        return [
            'contract_version' => $contractVersion,
            'checkout_session_id' => $sessionId,
            'geo_country_code' => $country,
            'currency' => $currency,
            'amount_cents' => $amountCents,
            'local_mandate_consent' => $consent,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   checkout_session_id: string,
     *   geo_country_code: string,
     *   currency: string,
     *   amount_cents: int,
     *   local_mandate_consent: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function selectRail(array $validated, string $tenantId, bool $degraded): array
    {
        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'selection_status' => 'degraded_card_only_fallback',
                'geo_country_code' => $validated['geo_country_code'],
                'selected_rail' => 'card',
                'fallback_rails' => ['card'],
                'pending_settlement_ux' => false,
                'local_mandate_verified' => true,
                'expected_conversion_lift_bps' => 0,
                'selection_sha256' => hash('sha256', $tenantId . '|' . $validated['checkout_session_id'] . '|degraded_card'),
            ];
        }

        $spec = self::COUNTRY_RAILS[$validated['geo_country_code']] ?? [
            'rail' => 'card',
            'async' => false,
            'lift_bps' => 0,
            'currency' => $validated['currency'],
        ];

        $status = $spec['async'] ? 'async_rail_pending_settlement_ux' : 'instant_local_rail_selected';

        return [
            'contract_version' => $validated['contract_version'],
            'selection_status' => $status,
            'geo_country_code' => $validated['geo_country_code'],
            'selected_rail' => $spec['rail'],
            'fallback_rails' => $spec['rail'] === 'card' ? ['card'] : [$spec['rail'], 'card'],
            'pending_settlement_ux' => $spec['async'],
            'local_mandate_verified' => true,
            'expected_conversion_lift_bps' => $spec['lift_bps'],
            'selection_sha256' => hash('sha256', $tenantId . '|' . $validated['checkout_session_id'] . '|' . $spec['rail']),
        ];
    }
}
