<?php

declare(strict_types=1);

namespace App\Production\Batch9\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch9\Repositories\F43RampedContractsRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F43: Multi-Year Ramped B2B Contracts & Co-Term — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Multi-year ramp schedule validation & chronological non-overlapping window state machine
 *  - Exact integer-cent TCV/ACV & optional co-term add-on proration calculation
 *  - Deterministic signed contract SHA-256 digest
 *  - [SES-2] deterministic fallback when tenant degrades (draft ramp schedule, no co-term invoices)
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F43RampedContractsService
{
    public const EVENT_TYPE = 'com.meridian.r20.multi_year_ramped_b2b_contracts_co_term.v1';
    public const SOURCE = '/api/v2/invoise_rj/multi-year-ramped-b2b-contracts-co-term';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F43RampedContractsRepository $repository,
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
        $computed = $this->computeContractSchedule($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f43_' . bin2hex(random_bytes(10));
        $status = $degraded ? 'degraded_draft_schedule' : 'contract_active';
        $quotaUnits = max(1, count($validated['ramps']) + ($validated['co_term_addon'] !== null ? 1 : 0));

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
            quotaUnits: $quotaUnits,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'contract_id' => $validated['contract_id'],
                'customer_id' => $validated['customer_id'],
                'currency' => $validated['currency'],
                'grand_total_tcv_cents' => $computed['grand_total_tcv_cents'],
                'contract_sha256' => $computed['contract_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Ramped B2B contract record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Ramped B2B contract record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeContractSchedule($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $status = $degraded ? 'degraded_draft_schedule' : 'contract_active';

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
                'contract_id' => $validated['contract_id'],
                'grand_total_tcv_cents' => $computed['grand_total_tcv_cents'],
                'contract_sha256' => $computed['contract_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Ramped B2B contract record not found.', retryable: false);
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
     *   customer_id: string,
     *   currency: string,
     *   ramps: list<array{
     *     phase: int,
     *     start_date: string,
     *     end_date: string,
     *     seats: int,
     *     unit_price_cents: int,
     *     months: int
     *   }>,
     *   co_term_addon: array{
     *     additional_seats: int,
     *     unit_price_cents: int,
     *     remaining_months: int
     *   }|null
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

        $contractId = trim((string) ($payload['contract_id'] ?? ''));
        if ($contractId === '') {
            throw new ProdFeatureException(400, 'INVALID_CONTRACT_ID', 'contract_id must be a non-empty string.', retryable: false);
        }

        $customerId = trim((string) ($payload['customer_id'] ?? ''));
        if ($customerId === '') {
            throw new ProdFeatureException(400, 'INVALID_CUSTOMER_ID', 'customer_id must be a non-empty string.', retryable: false);
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO 4217 code.', retryable: false);
        }

        $rawRamps = $payload['ramps'] ?? null;
        if (! is_array($rawRamps) || $rawRamps === []) {
            throw new ProdFeatureException(400, 'INVALID_RAMP_WINDOW', 'ramps must be a non-empty list of ramp phases.', retryable: false);
        }

        $ramps = [];
        $previousEndDate = null;

        foreach ($rawRamps as $rawRamp) {
            if (! is_array($rawRamp)) {
                throw new ProdFeatureException(400, 'INVALID_RAMP_WINDOW', 'Each ramp phase must be an object.', retryable: false);
            }

            $phaseRaw = $rawRamp['phase'] ?? null;
            if (! is_numeric($phaseRaw) || (int) $phaseRaw < 1 || (string) (int) $phaseRaw !== trim((string) $phaseRaw)) {
                throw new ProdFeatureException(400, 'INVALID_RAMP_WINDOW', 'Ramp phase must be an integer >= 1.', retryable: false);
            }
            $phase = (int) $phaseRaw;

            $startDate = $this->validateIsoDate(trim((string) ($rawRamp['start_date'] ?? '')), 'start_date');
            $endDate = $this->validateIsoDate(trim((string) ($rawRamp['end_date'] ?? '')), 'end_date');

            if ($endDate <= $startDate) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_RAMP_WINDOW',
                    "Ramp phase {$phase} end_date ({$endDate}) must be after start_date ({$startDate}).",
                    retryable: false,
                );
            }

            if ($previousEndDate !== null && $startDate <= $previousEndDate) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_RAMP_WINDOW',
                    "Ramp phase {$phase} start_date ({$startDate}) overlaps or precedes previous end_date ({$previousEndDate}).",
                    retryable: false,
                );
            }

            $seatsRaw = $rawRamp['seats'] ?? null;
            if (! is_numeric($seatsRaw) || (int) $seatsRaw < 1 || (string) (int) $seatsRaw !== trim((string) $seatsRaw)) {
                throw new ProdFeatureException(400, 'INVALID_RAMP_WINDOW', "Ramp phase {$phase} seats must be an integer >= 1.", retryable: false);
            }

            $unitPriceRaw = $rawRamp['unit_price_cents'] ?? null;
            if (! is_numeric($unitPriceRaw) || (int) $unitPriceRaw < 0 || (string) (int) $unitPriceRaw !== trim((string) $unitPriceRaw)) {
                throw new ProdFeatureException(400, 'INVALID_RAMP_WINDOW', "Ramp phase {$phase} unit_price_cents must be an integer >= 0.", retryable: false);
            }

            $monthsRaw = $rawRamp['months'] ?? null;
            if (! is_numeric($monthsRaw) || (int) $monthsRaw < 1 || (string) (int) $monthsRaw !== trim((string) $monthsRaw)) {
                throw new ProdFeatureException(400, 'INVALID_RAMP_WINDOW', "Ramp phase {$phase} months must be an integer >= 1.", retryable: false);
            }

            $ramps[] = [
                'phase' => $phase,
                'start_date' => $startDate,
                'end_date' => $endDate,
                'seats' => (int) $seatsRaw,
                'unit_price_cents' => (int) $unitPriceRaw,
                'months' => (int) $monthsRaw,
            ];
            $previousEndDate = $endDate;
        }

        $coTermAddon = null;
        if (array_key_exists('co_term_addon', $payload) && $payload['co_term_addon'] !== null) {
            $rawAddon = $payload['co_term_addon'];
            if (! is_array($rawAddon)) {
                throw new ProdFeatureException(400, 'INVALID_CO_TERM_ADDON', 'co_term_addon must be an object or null.', retryable: false);
            }

            $additionalSeatsRaw = $rawAddon['additional_seats'] ?? null;
            if (! is_numeric($additionalSeatsRaw) || (int) $additionalSeatsRaw < 1 || (string) (int) $additionalSeatsRaw !== trim((string) $additionalSeatsRaw)) {
                throw new ProdFeatureException(400, 'INVALID_CO_TERM_ADDON', 'co_term_addon.additional_seats must be an integer >= 1.', retryable: false);
            }

            $addonPriceRaw = $rawAddon['unit_price_cents'] ?? null;
            if (! is_numeric($addonPriceRaw) || (int) $addonPriceRaw < 0 || (string) (int) $addonPriceRaw !== trim((string) $addonPriceRaw)) {
                throw new ProdFeatureException(400, 'INVALID_CO_TERM_ADDON', 'co_term_addon.unit_price_cents must be an integer >= 0.', retryable: false);
            }

            $remainingMonthsRaw = $rawAddon['remaining_months'] ?? null;
            if (! is_numeric($remainingMonthsRaw) || (int) $remainingMonthsRaw < 1 || (string) (int) $remainingMonthsRaw !== trim((string) $remainingMonthsRaw)) {
                throw new ProdFeatureException(400, 'INVALID_CO_TERM_ADDON', 'co_term_addon.remaining_months must be an integer >= 1.', retryable: false);
            }

            $coTermAddon = [
                'additional_seats' => (int) $additionalSeatsRaw,
                'unit_price_cents' => (int) $addonPriceRaw,
                'remaining_months' => (int) $remainingMonthsRaw,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'contract_id' => $contractId,
            'customer_id' => $customerId,
            'currency' => $currency,
            'ramps' => $ramps,
            'co_term_addon' => $coTermAddon,
        ];
    }

    private function validateIsoDate(string $date, string $fieldName): string
    {
        if (preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $date, $matches) !== 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_RAMP_WINDOW',
                "Ramp {$fieldName} must be in YYYY-MM-DD format.",
                retryable: false,
            );
        }

        $year = (int) $matches[1];
        $month = (int) $matches[2];
        $day = (int) $matches[3];

        if (! checkdate($month, $day, $year)) {
            throw new ProdFeatureException(
                400,
                'INVALID_RAMP_WINDOW',
                "Ramp {$fieldName} ({$date}) is not a valid calendar date.",
                retryable: false,
            );
        }

        return $date;
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   contract_id: string,
     *   customer_id: string,
     *   currency: string,
     *   ramps: list<array{
     *     phase: int,
     *     start_date: string,
     *     end_date: string,
     *     seats: int,
     *     unit_price_cents: int,
     *     months: int
     *   }>,
     *   co_term_addon: array{
     *     additional_seats: int,
     *     unit_price_cents: int,
     *     remaining_months: int
     *   }|null
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeContractSchedule(
        array $validated,
        string $tenantId,
        bool $degraded,
    ): array {
        $phaseBreakdowns = [];
        $totalContractValueCents = 0;
        $totalMonths = 0;

        foreach ($validated['ramps'] as $ramp) {
            $phaseTotalCents = $ramp['seats'] * $ramp['unit_price_cents'] * $ramp['months'];
            $totalContractValueCents += $phaseTotalCents;
            $totalMonths += $ramp['months'];

            $phaseBreakdowns[] = [
                'phase' => $ramp['phase'],
                'start_date' => $ramp['start_date'],
                'end_date' => $ramp['end_date'],
                'seats' => $ramp['seats'],
                'unit_price_cents' => $ramp['unit_price_cents'],
                'months' => $ramp['months'],
                'phase_total_cents' => $phaseTotalCents,
            ];
        }

        $coTermAddonCents = 0;
        $coTermSummary = null;
        if ($validated['co_term_addon'] !== null) {
            $addon = $validated['co_term_addon'];
            $coTermAddonCents = $addon['additional_seats'] * $addon['unit_price_cents'] * $addon['remaining_months'];
            $coTermSummary = [
                'additional_seats' => $addon['additional_seats'],
                'unit_price_cents' => $addon['unit_price_cents'],
                'remaining_months' => $addon['remaining_months'],
                'co_term_addon_cents' => $coTermAddonCents,
                'invoice_issued' => ! $degraded,
            ];
        }

        $grandTotalTcvCents = $totalContractValueCents + $coTermAddonCents;
        $acvCents = intdiv($totalContractValueCents * 12, max(1, $totalMonths));

        $canonicalForHash = json_encode([
            'tenant_id' => $tenantId,
            'contract_version' => $validated['contract_version'],
            'contract_id' => $validated['contract_id'],
            'customer_id' => $validated['customer_id'],
            'currency' => $validated['currency'],
            'ramps' => $phaseBreakdowns,
            'total_contract_value_cents' => $totalContractValueCents,
            'co_term_addon_cents' => $coTermAddonCents,
            'grand_total_tcv_cents' => $grandTotalTcvCents,
        ], JSON_THROW_ON_ERROR);

        $contractSha256 = hash('sha256', $canonicalForHash);

        return [
            'contract_version' => $validated['contract_version'],
            'contract_id' => $validated['contract_id'],
            'customer_id' => $validated['customer_id'],
            'currency' => $validated['currency'],
            'phase_count' => count($phaseBreakdowns),
            'total_months' => $totalMonths,
            'phases' => $phaseBreakdowns,
            'total_contract_value_cents' => $totalContractValueCents,
            'acv_cents' => $acvCents,
            'co_term_addon' => $coTermSummary,
            'co_term_addon_cents' => $coTermAddonCents,
            'grand_total_tcv_cents' => $grandTotalTcvCents,
            'contract_sha256' => $contractSha256,
            'invoices_issued' => ! $degraded,
            'schedule_state' => $degraded ? 'draft_schedule_only' : 'committed_active',
        ];
    }
}
