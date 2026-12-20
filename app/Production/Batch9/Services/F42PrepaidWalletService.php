<?php

declare(strict_types=1);

namespace App\Production\Batch9\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch9\Repositories\F42PrepaidWalletRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F42: Prepaid Credit Wallet & Auto-Top-Up Ledger — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Deterministic priority & earliest-expiry integer-cent burn-down draw (zero floating-point drift)
 *  - Auto-top-up threshold trigger & immutable SHA-256 ledger entry digest
 *  - < 15ms wallet draw SLA telemetry
 *  - [SES-2] deterministic hold-only fallback when tenant control-plane degrades (no external top-up charge)
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F42PrepaidWalletService
{
    public const EVENT_TYPE = 'com.meridian.r20.prepaid_credit_wallet_auto_top_up_ledger.v1';
    public const SOURCE = '/api/v2/invoise_rj/prepaid-wallet';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/prepaid-credit-wallet-auto-top-up-ledger';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const SLA_DRAW_MS = 15;

    public function __construct(
        private readonly F42PrepaidWalletRepository $repository,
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
        $computed = $this->computeWalletBurn($validated, $principal->tenantId, $degraded);

        $status = (string) $computed['status'];
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f42_' . bin2hex(random_bytes(10));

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
            quotaUnits: max(1, count($validated['grants'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'wallet_id' => $validated['wallet_id'],
                'currency' => $validated['currency'],
                'burn_amount_cents' => $validated['burn_amount_cents'],
                'auto_top_up_triggered' => $computed['auto_top_up_triggered'],
                'degraded_fallback_used' => $degraded,
                'ledger_entry_sha256' => $computed['ledger_entry_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Prepaid credit wallet ledger record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Prepaid credit wallet ledger record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeWalletBurn($validated, $principal->tenantId, $degraded);

        $status = (string) $computed['status'];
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
                'wallet_id' => $validated['wallet_id'],
                'auto_top_up_triggered' => $computed['auto_top_up_triggered'],
                'degraded_fallback_used' => $degraded,
                'ledger_entry_sha256' => $computed['ledger_entry_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Prepaid credit wallet ledger record not found.', retryable: false);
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
     *   wallet_id: string,
     *   currency: string,
     *   burn_amount_cents: int,
     *   allow_overdraft: bool,
     *   auto_top_up_threshold_cents: int,
     *   auto_top_up_amount_cents: int,
     *   as_of_date: string,
     *   grants: list<array{grant_id: string, priority: int, expires_at: string, balance_cents: int}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $walletId = trim((string) ($payload['wallet_id'] ?? ''));
        if ($walletId === '') {
            throw new ProdFeatureException(400, 'INVALID_WALLET_ID', 'wallet_id must be a non-empty string.', retryable: false);
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO 4217 code.', retryable: false);
        }

        $rawBurn = $payload['burn_amount_cents'] ?? null;
        if (! is_numeric($rawBurn) || (int) $rawBurn <= 0) {
            throw new ProdFeatureException(400, 'INVALID_BURN_AMOUNT', 'burn_amount_cents must be an integer greater than 0.', retryable: false);
        }
        $burnAmountCents = (int) $rawBurn;

        $allowOverdraft = (bool) ($payload['allow_overdraft'] ?? false);

        $rawThreshold = $payload['auto_top_up_threshold_cents'] ?? 0;
        if (! is_numeric($rawThreshold) || (int) $rawThreshold < 0) {
            throw new ProdFeatureException(400, 'INVALID_AUTO_TOP_UP_THRESHOLD', 'auto_top_up_threshold_cents must be an integer >= 0.', retryable: false);
        }
        $autoTopUpThresholdCents = (int) $rawThreshold;

        $rawTopUpAmount = $payload['auto_top_up_amount_cents'] ?? 0;
        if (! is_numeric($rawTopUpAmount) || (int) $rawTopUpAmount < 0) {
            throw new ProdFeatureException(400, 'INVALID_AUTO_TOP_UP_AMOUNT', 'auto_top_up_amount_cents must be an integer >= 0.', retryable: false);
        }
        $autoTopUpAmountCents = (int) $rawTopUpAmount;

        $asOfDate = trim((string) ($payload['as_of_date'] ?? gmdate('Y-m-d')));
        if (! $this->isValidIsoDate($asOfDate)) {
            throw new ProdFeatureException(400, 'INVALID_AS_OF_DATE', 'as_of_date must be a valid YYYY-MM-DD date.', retryable: false);
        }

        $rawGrants = $payload['grants'] ?? null;
        if (! is_array($rawGrants) || $rawGrants === []) {
            throw new ProdFeatureException(400, 'INVALID_GRANTS', 'grants must be a non-empty list of credit grant objects.', retryable: false);
        }

        $grants = [];
        foreach ($rawGrants as $grantRaw) {
            if (! is_array($grantRaw)) {
                throw new ProdFeatureException(400, 'INVALID_GRANT', 'Each grant must be an object with grant_id, priority, expires_at, and balance_cents.', retryable: false);
            }

            $grantId = trim((string) ($grantRaw['grant_id'] ?? ''));
            if ($grantId === '') {
                throw new ProdFeatureException(400, 'INVALID_GRANT_ID', 'Each grant must have a non-empty grant_id.', retryable: false);
            }

            $rawPriority = $grantRaw['priority'] ?? null;
            if (! is_numeric($rawPriority)) {
                throw new ProdFeatureException(400, 'INVALID_GRANT_PRIORITY', "Grant {$grantId} must have an integer priority.", retryable: false);
            }

            $expiresAt = trim((string) ($grantRaw['expires_at'] ?? ''));
            if (! $this->isValidIsoDate($expiresAt)) {
                throw new ProdFeatureException(400, 'INVALID_GRANT_EXPIRY', "Grant {$grantId} expires_at must be a valid YYYY-MM-DD date.", retryable: false);
            }

            $rawBalance = $grantRaw['balance_cents'] ?? null;
            if (! is_numeric($rawBalance) || (int) $rawBalance < 0) {
                throw new ProdFeatureException(400, 'INVALID_GRANT_BALANCE', "Grant {$grantId} balance_cents must be an integer >= 0.", retryable: false);
            }

            $grants[] = [
                'grant_id' => $grantId,
                'priority' => (int) $rawPriority,
                'expires_at' => $expiresAt,
                'balance_cents' => (int) $rawBalance,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'wallet_id' => $walletId,
            'currency' => $currency,
            'burn_amount_cents' => $burnAmountCents,
            'allow_overdraft' => $allowOverdraft,
            'auto_top_up_threshold_cents' => $autoTopUpThresholdCents,
            'auto_top_up_amount_cents' => $autoTopUpAmountCents,
            'as_of_date' => $asOfDate,
            'grants' => $grants,
        ];
    }

    private function isValidIsoDate(string $date): bool
    {
        if (preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $date, $matches) !== 1) {
            return false;
        }

        return checkdate((int) $matches[2], (int) $matches[3], (int) $matches[1]);
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   wallet_id: string,
     *   currency: string,
     *   burn_amount_cents: int,
     *   allow_overdraft: bool,
     *   auto_top_up_threshold_cents: int,
     *   auto_top_up_amount_cents: int,
     *   as_of_date: string,
     *   grants: list<array{grant_id: string, priority: int, expires_at: string, balance_cents: int}>
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeWalletBurn(array $validated, string $tenantId, bool $degraded): array
    {
        $drawStartedAt = hrtime(true);

        $activeGrants = [];
        $expiredGrantCount = 0;
        $expiredBalanceCents = 0;
        foreach ($validated['grants'] as $grant) {
            if ($grant['expires_at'] < $validated['as_of_date']) {
                $expiredGrantCount++;
                $expiredBalanceCents += $grant['balance_cents'];
                continue;
            }
            $activeGrants[] = $grant;
        }

        usort($activeGrants, static function (array $a, array $b): int {
            $priorityCmp = $a['priority'] <=> $b['priority'];
            if ($priorityCmp !== 0) {
                return $priorityCmp;
            }

            $expiryCmp = strcmp($a['expires_at'], $b['expires_at']);
            if ($expiryCmp !== 0) {
                return $expiryCmp;
            }

            return strcmp($a['grant_id'], $b['grant_id']);
        });

        $availableBalanceCents = 0;
        foreach ($activeGrants as $grant) {
            $availableBalanceCents += $grant['balance_cents'];
        }

        if (! $validated['allow_overdraft'] && $validated['burn_amount_cents'] > $availableBalanceCents) {
            throw new ProdFeatureException(
                400,
                'INSUFFICIENT_WALLET_BALANCE',
                "Insufficient active wallet balance: requested {$validated['burn_amount_cents']} cents, available {$availableBalanceCents} cents.",
                retryable: false,
            );
        }

        $remainingToBurn = $validated['burn_amount_cents'];
        $drawAllocations = [];
        $updatedGrants = [];

        foreach ($activeGrants as $grant) {
            $drawnCents = $remainingToBurn > 0 ? min($remainingToBurn, $grant['balance_cents']) : 0;
            $remainingToBurn -= $drawnCents;
            $postBalanceCents = $grant['balance_cents'] - $drawnCents;

            if ($drawnCents > 0) {
                $drawAllocations[] = [
                    'grant_id' => $grant['grant_id'],
                    'priority' => $grant['priority'],
                    'expires_at' => $grant['expires_at'],
                    'drawn_cents' => $drawnCents,
                    'remaining_cents' => $postBalanceCents,
                ];
            }

            $updatedGrants[] = [
                'grant_id' => $grant['grant_id'],
                'priority' => $grant['priority'],
                'expires_at' => $grant['expires_at'],
                'balance_cents' => $postBalanceCents,
            ];
        }

        $overdraftCents = $remainingToBurn;
        $remainingBalanceCents = $availableBalanceCents - $validated['burn_amount_cents'];

        if ($degraded) {
            $autoTopUpTriggered = false;
            $postTopUpBalanceCents = $remainingBalanceCents;
            $status = 'degraded_hold_only';
        } elseif (
            $remainingBalanceCents < $validated['auto_top_up_threshold_cents']
            && $validated['auto_top_up_amount_cents'] > 0
        ) {
            $autoTopUpTriggered = true;
            $postTopUpBalanceCents = $remainingBalanceCents + $validated['auto_top_up_amount_cents'];
            $status = 'settled_with_auto_top_up';
        } else {
            $autoTopUpTriggered = false;
            $postTopUpBalanceCents = $remainingBalanceCents;
            $status = 'settled';
        }

        $drawLatencyMs = (int) round((hrtime(true) - $drawStartedAt) / 1_000_000);

        $ledgerPayload = [
            'tenant_id' => $tenantId,
            'wallet_id' => $validated['wallet_id'],
            'currency' => $validated['currency'],
            'as_of_date' => $validated['as_of_date'],
            'burn_amount_cents' => $validated['burn_amount_cents'],
            'available_balance_cents' => $availableBalanceCents,
            'remaining_balance_cents' => $remainingBalanceCents,
            'overdraft_cents' => $overdraftCents,
            'auto_top_up_triggered' => $autoTopUpTriggered,
            'auto_top_up_amount_cents' => $autoTopUpTriggered ? $validated['auto_top_up_amount_cents'] : 0,
            'post_top_up_balance_cents' => $postTopUpBalanceCents,
            'draw_allocations' => $drawAllocations,
            'status' => $status,
        ];

        $ledgerDigest = hash('sha256', (string) json_encode($ledgerPayload, JSON_UNESCAPED_SLASHES));

        return [
            'contract_version' => $validated['contract_version'],
            'status' => $status,
            'wallet_id' => $validated['wallet_id'],
            'currency' => $validated['currency'],
            'as_of_date' => $validated['as_of_date'],
            'available_balance_cents' => $availableBalanceCents,
            'expired_grant_count' => $expiredGrantCount,
            'expired_balance_cents' => $expiredBalanceCents,
            'burn_amount_cents' => $validated['burn_amount_cents'],
            'remaining_balance_cents' => $remainingBalanceCents,
            'overdraft_cents' => $overdraftCents,
            'auto_top_up_threshold_cents' => $validated['auto_top_up_threshold_cents'],
            'auto_top_up_amount_cents' => $validated['auto_top_up_amount_cents'],
            'auto_top_up_triggered' => $autoTopUpTriggered,
            'post_top_up_balance_cents' => $postTopUpBalanceCents,
            'draw_allocations' => $drawAllocations,
            'updated_grants' => $updatedGrants,
            'ledger_entry_sha256' => $ledgerDigest,
            'degraded_fallback_used' => $degraded,
            'sla' => [
                'target_draw_ms' => self::SLA_DRAW_MS,
                'measured_draw_ms' => $drawLatencyMs,
                'sla_met' => $drawLatencyMs < self::SLA_DRAW_MS,
            ],
        ];
    }
}
