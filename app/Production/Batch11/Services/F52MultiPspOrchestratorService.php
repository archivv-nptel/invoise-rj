<?php

declare(strict_types=1);

namespace App\Production\Batch11\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch11\Repositories\F52MultiPspOrchestratorRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F52: Zero-Take-Rate Multi-PSP Orchestrator — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - PCI-free network-token vault validation (rejects card_number, pan, cvv, cvc -> 400 PCI_RAW_CARD_DATA_FORBIDDEN)
 *  - Zero-take-rate failover selection ranked by (auth_rate_bps DESC, fee_bps ASC, psp ASC)
 *  - 0% platform take-rate enforcement and savings calculation vs Stripe 0.7% Billing tax
 *  - [SES-2] deterministic fallback when tenant degrades: first healthy currency-supporting PSP only
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F52MultiPspOrchestratorService
{
    public const EVENT_TYPE = 'com.meridian.r20.zero_take_rate_multi_psp_orchestrator.v1';
    public const SOURCE = '/api/v2/invoise_rj/multi-psp-orchestrator';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const PLATFORM_TAKE_RATE_BPS = 0;
    private const STRIPE_BILLING_TAKE_RATE_BPS = 70;

    /**
     * @var list<string>
     */
    private const FORBIDDEN_PCI_FIELDS = ['card_number', 'pan', 'cvv', 'cvc'];

    public function __construct(
        private readonly F52MultiPspOrchestratorRepository $repository,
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
        $computed = $this->selectPspRoute($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f52_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_primary_only' : 'routed',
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
                'payment_intent_id' => $validated['payment_intent_id'],
                'selected_psp' => $computed['selected_psp'],
                'platform_take_rate_bps' => $computed['platform_take_rate_bps'],
                'take_rate_savings_cents' => $computed['take_rate_savings_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-PSP orchestrator record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-PSP orchestrator record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->selectPspRoute($validated, $principal->tenantId, $degraded);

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
            status: $degraded ? 'degraded_primary_only' : 'routed',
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
                'selected_psp' => $computed['selected_psp'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Multi-PSP orchestrator record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<mixed>  $data
     */
    private function assertNoRawCardData(array $data): void
    {
        foreach ($data as $key => $value) {
            if (is_string($key) && in_array(strtolower($key), self::FORBIDDEN_PCI_FIELDS, true)) {
                throw new ProdFeatureException(
                    400,
                    'PCI_RAW_CARD_DATA_FORBIDDEN',
                    "Raw card field '{$key}' is forbidden; supply a PSP-agnostic network_token_id instead.",
                    retryable: false,
                );
            }
            if (is_array($value)) {
                $this->assertNoRawCardData($value);
            }
        }
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   payment_intent_id: string,
     *   currency: string,
     *   amount_cents: int,
     *   network_token_id: string,
     *   psps: list<array{psp: string, healthy: bool, auth_rate_bps: int, fee_bps: int, supported_currencies: list<string>}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $this->assertNoRawCardData($payload);

        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $paymentIntentId = trim((string) ($payload['payment_intent_id'] ?? ''));
        if ($paymentIntentId === '') {
            throw new ProdFeatureException(400, 'INVALID_PAYMENT_INTENT_ID', 'payment_intent_id is required.', retryable: false);
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO code.', retryable: false);
        }

        $amountCents = isset($payload['amount_cents']) && is_numeric($payload['amount_cents']) ? (int) $payload['amount_cents'] : 0;
        if ($amountCents <= 0) {
            throw new ProdFeatureException(400, 'INVALID_AMOUNT_CENTS', 'amount_cents must be an integer greater than 0.', retryable: false);
        }

        $networkTokenId = trim((string) ($payload['network_token_id'] ?? ''));
        if ($networkTokenId === '') {
            throw new ProdFeatureException(400, 'INVALID_NETWORK_TOKEN', 'network_token_id is required.', retryable: false);
        }

        $rawPsps = $payload['psps'] ?? null;
        if (! is_array($rawPsps) || $rawPsps === []) {
            throw new ProdFeatureException(400, 'MISSING_PSPS', 'At least one PSP candidate is required.', retryable: false);
        }

        $psps = [];
        foreach ($rawPsps as $raw) {
            if (! is_array($raw)) {
                throw new ProdFeatureException(400, 'INVALID_PSP_ENTRY', 'Each PSP entry must be an object.', retryable: false);
            }

            $psp = trim((string) ($raw['psp'] ?? ''));
            $healthy = $raw['healthy'] ?? null;
            $authRateBps = isset($raw['auth_rate_bps']) && is_numeric($raw['auth_rate_bps']) ? (int) $raw['auth_rate_bps'] : -1;
            $feeBps = isset($raw['fee_bps']) && is_numeric($raw['fee_bps']) ? (int) $raw['fee_bps'] : -1;
            $rawCurrencies = $raw['supported_currencies'] ?? null;

            if ($psp === '' || ! is_bool($healthy) || $authRateBps < 0 || $authRateBps > 10000 || $feeBps < 0 || ! is_array($rawCurrencies) || $rawCurrencies === []) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_PSP_ENTRY',
                    'Each PSP entry requires psp, bool healthy, auth_rate_bps (0..10000), fee_bps >= 0, and non-empty supported_currencies.',
                    retryable: false,
                );
            }

            $currencies = [];
            foreach ($rawCurrencies as $rawCurrency) {
                $code = strtoupper(trim((string) $rawCurrency));
                if (! preg_match('/^[A-Z]{3}$/', $code)) {
                    throw new ProdFeatureException(400, 'INVALID_PSP_CURRENCY', "Invalid supported currency '{$code}' for PSP '{$psp}'.", retryable: false);
                }
                $currencies[] = $code;
            }

            $psps[] = [
                'psp' => $psp,
                'healthy' => $healthy,
                'auth_rate_bps' => $authRateBps,
                'fee_bps' => $feeBps,
                'supported_currencies' => $currencies,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'payment_intent_id' => $paymentIntentId,
            'currency' => $currency,
            'amount_cents' => $amountCents,
            'network_token_id' => $networkTokenId,
            'psps' => $psps,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   payment_intent_id: string,
     *   currency: string,
     *   amount_cents: int,
     *   network_token_id: string,
     *   psps: list<array{psp: string, healthy: bool, auth_rate_bps: int, fee_bps: int, supported_currencies: list<string>}>
     * }  $validated
     * @return array<string, mixed>
     */
    private function selectPspRoute(
        array $validated,
        string $tenantId,
        bool $degraded,
    ): array {
        $eligible = [];
        foreach ($validated['psps'] as $candidate) {
            if ($candidate['healthy'] && in_array($validated['currency'], $candidate['supported_currencies'], true)) {
                $eligible[] = $candidate;
            }
        }

        if ($eligible === []) {
            throw new ProdFeatureException(
                400,
                'NO_HEALTHY_PSP_AVAILABLE',
                "No healthy PSP supports currency {$validated['currency']}.",
                retryable: true,
            );
        }

        if ($degraded) {
            $selected = $eligible[0];
            $failoverChain = [$selected['psp']];
        } else {
            usort($eligible, static function (array $a, array $b): int {
                if ($a['auth_rate_bps'] !== $b['auth_rate_bps']) {
                    return $b['auth_rate_bps'] <=> $a['auth_rate_bps'];
                }
                if ($a['fee_bps'] !== $b['fee_bps']) {
                    return $a['fee_bps'] <=> $b['fee_bps'];
                }

                return strcmp($a['psp'], $b['psp']);
            });

            $selected = $eligible[0];
            $failoverChain = array_map(
                static fn (array $entry): string => $entry['psp'],
                $eligible,
            );
        }

        $amountCents = $validated['amount_cents'];
        $pspFeeCents = intdiv($amountCents * $selected['fee_bps'], 10000);
        $takeRateSavingsCents = intdiv($amountCents * self::STRIPE_BILLING_TAKE_RATE_BPS, 10000);

        $routingSha256 = hash('sha256', (string) json_encode([
            'tenant_id' => $tenantId,
            'payment_intent_id' => $validated['payment_intent_id'],
            'currency' => $validated['currency'],
            'amount_cents' => $amountCents,
            'network_token_id' => $validated['network_token_id'],
            'selected_psp' => $selected['psp'],
            'failover_chain' => $failoverChain,
            'platform_take_rate_bps' => self::PLATFORM_TAKE_RATE_BPS,
            'psp_fee_cents' => $pspFeeCents,
            'take_rate_savings_cents' => $takeRateSavingsCents,
            'degraded_fallback_used' => $degraded,
        ], JSON_UNESCAPED_SLASHES));

        return [
            'contract_version' => $validated['contract_version'],
            'payment_intent_id' => $validated['payment_intent_id'],
            'currency' => $validated['currency'],
            'amount_cents' => $amountCents,
            'network_token_id' => $validated['network_token_id'],
            'selected_psp' => $selected['psp'],
            'selected_auth_rate_bps' => $selected['auth_rate_bps'],
            'selected_fee_bps' => $selected['fee_bps'],
            'failover_chain' => $failoverChain,
            'platform_take_rate_bps' => self::PLATFORM_TAKE_RATE_BPS,
            'psp_fee_cents' => $pspFeeCents,
            'take_rate_savings_cents' => $takeRateSavingsCents,
            'degraded_fallback_used' => $degraded,
            'routing_sha256' => $routingSha256,
        ];
    }
}
