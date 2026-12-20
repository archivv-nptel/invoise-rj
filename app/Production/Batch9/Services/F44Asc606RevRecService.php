<?php

declare(strict_types=1);

namespace App\Production\Batch9\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch9\Repositories\F44Asc606RevRecRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F44: Automated ASC 606 / IFRS 15 RevRec Engine — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Relative Standalone Selling Price (SSP) allocation using exact integer-cent largest-remainder distribution
 *  - Daily straight-line waterfall for ratable obligations & point-in-time recognition
 *  - Balanced double-entry journal lines (DR 2100 Deferred Revenue / CR 4000 Recognized Revenue)
 *  - SOX/GAAP revrec_audit_sha256 digest
 *  - [SES-2] deterministic CPA preview fallback without GL posting when tenant degrades
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F44Asc606RevRecService
{
    public const EVENT_TYPE = 'com.meridian.r20.automated_asc_606_ifrs_15_revrec_engine.v1';
    public const SOURCE = '/api/v2/invoise_rj/asc606-revrec';
    public const SOURCE_ALIAS = '/api/v2/invoise_rj/automated-asc-606-ifrs-15-revrec-engine';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /**
     * Supported accounting standards.
     *
     * @var list<string>
     */
    private const SUPPORTED_STANDARDS = ['ASC_606', 'IFRS_15'];

    /**
     * Supported revenue recognition types.
     *
     * @var list<string>
     */
    private const RECOGNITION_TYPES = ['point_in_time', 'ratable'];

    public function __construct(
        private readonly F44Asc606RevRecRepository $repository,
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
        $computed = $this->computeRevRec($validated, $principal->tenantId, $degraded, $secret);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f44_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_cpa_preview' : 'revrec_posted',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['obligations'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'contract_id' => $validated['contract_id'],
                'accounting_standard' => $validated['accounting_standard'],
                'gl_posted' => ! $degraded,
                'degraded_fallback_used' => $degraded,
                'revrec_audit_sha256' => $computed['revrec_audit_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'ASC 606 / IFRS 15 RevRec schedule not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'ASC 606 / IFRS 15 RevRec schedule not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeRevRec($validated, $principal->tenantId, $degraded, $secret);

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
            status: $degraded ? 'degraded_cpa_preview' : 'revrec_posted',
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
                'gl_posted' => ! $degraded,
                'degraded_fallback_used' => $degraded,
                'revrec_audit_sha256' => $computed['revrec_audit_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'ASC 606 / IFRS 15 RevRec schedule not found.', retryable: false);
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
     *   accounting_standard: string,
     *   currency: string,
     *   total_transaction_price_cents: int,
     *   elapsed_days: int,
     *   obligations: list<array{
     *     obligation_id: string,
     *     name: string,
     *     ssp_cents: int,
     *     recognition_type: string,
     *     service_days: int
     *   }>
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

        $standard = strtoupper(trim((string) ($payload['accounting_standard'] ?? '')));
        if (! in_array($standard, self::SUPPORTED_STANDARDS, true)) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_STANDARD',
                'accounting_standard must be ASC_606 or IFRS_15.',
                retryable: false,
            );
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? 'USD')));
        if (preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO-4217 code.', retryable: false);
        }

        $rawTotalPrice = $payload['total_transaction_price_cents'] ?? null;
        if (! is_numeric($rawTotalPrice) || (int) $rawTotalPrice <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_TRANSACTION_PRICE',
                'total_transaction_price_cents must be an integer > 0.',
                retryable: false,
            );
        }
        $totalPriceCents = (int) $rawTotalPrice;

        $rawElapsedDays = $payload['elapsed_days'] ?? null;
        if (! is_numeric($rawElapsedDays) || (int) $rawElapsedDays < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_ELAPSED_DAYS',
                'elapsed_days must be an integer >= 0.',
                retryable: false,
            );
        }
        $elapsedDays = (int) $rawElapsedDays;

        $rawObligations = $payload['obligations'] ?? null;
        if (! is_array($rawObligations) || $rawObligations === []) {
            throw new ProdFeatureException(
                400,
                'INVALID_OBLIGATIONS',
                'obligations must be a non-empty array of performance obligations.',
                retryable: false,
            );
        }

        $obligations = [];
        $seenIds = [];
        foreach ($rawObligations as $obRaw) {
            if (! is_array($obRaw)) {
                throw new ProdFeatureException(400, 'INVALID_OBLIGATION', 'Each obligation must be an object.', retryable: false);
            }

            $obligationId = trim((string) ($obRaw['obligation_id'] ?? ''));
            if ($obligationId === '') {
                throw new ProdFeatureException(400, 'INVALID_OBLIGATION_ID', 'obligation_id must be a non-empty string.', retryable: false);
            }
            if (isset($seenIds[$obligationId])) {
                throw new ProdFeatureException(400, 'DUPLICATE_OBLIGATION_ID', "Duplicate obligation_id: {$obligationId}", retryable: false);
            }
            $seenIds[$obligationId] = true;

            $name = trim((string) ($obRaw['name'] ?? ''));
            if ($name === '') {
                throw new ProdFeatureException(400, 'INVALID_OBLIGATION_NAME', 'obligation name must be a non-empty string.', retryable: false);
            }

            $rawSsp = $obRaw['ssp_cents'] ?? null;
            if (! is_numeric($rawSsp) || (int) $rawSsp <= 0) {
                throw new ProdFeatureException(400, 'INVALID_SSP', "ssp_cents for {$obligationId} must be an integer > 0.", retryable: false);
            }
            $sspCents = (int) $rawSsp;

            $recognitionType = strtolower(trim((string) ($obRaw['recognition_type'] ?? '')));
            if (! in_array($recognitionType, self::RECOGNITION_TYPES, true)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_RECOGNITION_TYPE',
                    "recognition_type for {$obligationId} must be point_in_time or ratable.",
                    retryable: false,
                );
            }

            $rawServiceDays = $obRaw['service_days'] ?? null;
            if (! is_numeric($rawServiceDays) || (int) $rawServiceDays < 1) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_SERVICE_DAYS',
                    "service_days for {$obligationId} must be an integer >= 1.",
                    retryable: false,
                );
            }
            $serviceDays = (int) $rawServiceDays;

            $obligations[] = [
                'obligation_id' => $obligationId,
                'name' => $name,
                'ssp_cents' => $sspCents,
                'recognition_type' => $recognitionType,
                'service_days' => $serviceDays,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'contract_id' => $contractId,
            'accounting_standard' => $standard,
            'currency' => $currency,
            'total_transaction_price_cents' => $totalPriceCents,
            'elapsed_days' => $elapsedDays,
            'obligations' => $obligations,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   contract_id: string,
     *   accounting_standard: string,
     *   currency: string,
     *   total_transaction_price_cents: int,
     *   elapsed_days: int,
     *   obligations: list<array{
     *     obligation_id: string,
     *     name: string,
     *     ssp_cents: int,
     *     recognition_type: string,
     *     service_days: int
     *   }>
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeRevRec(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
    ): array {
        $obligations = $validated['obligations'];
        $totalPriceCents = $validated['total_transaction_price_cents'];
        $elapsedDays = $validated['elapsed_days'];
        $currency = $validated['currency'];

        $totalSspCents = 0;
        foreach ($obligations as $ob) {
            $totalSspCents += $ob['ssp_cents'];
        }

        // Step 1: Exact integer-cent largest-remainder SSP allocation
        $allocatedByIndex = [];
        $remainders = [];
        $allocatedFloorSum = 0;

        foreach ($obligations as $index => $ob) {
            $numerator = $totalPriceCents * $ob['ssp_cents'];
            $floorShare = intdiv($numerator, $totalSspCents);
            $remainder = $numerator % $totalSspCents;

            $allocatedByIndex[$index] = $floorShare;
            $allocatedFloorSum += $floorShare;
            $remainders[] = ['index' => $index, 'remainder' => $remainder];
        }

        $leftoverCents = $totalPriceCents - $allocatedFloorSum;
        usort($remainders, static function (array $a, array $b): int {
            if ($b['remainder'] !== $a['remainder']) {
                return $b['remainder'] <=> $a['remainder'];
            }

            return $a['index'] <=> $b['index'];
        });

        for ($i = 0; $i < $leftoverCents; $i++) {
            $targetIndex = $remainders[$i]['index'];
            $allocatedByIndex[$targetIndex] += 1;
        }

        // Step 2: Daily straight-line waterfall & balanced double-entry journal lines
        $schedules = [];
        $journalLines = [];
        $totalAllocatedCents = 0;
        $totalRecognizedCents = 0;
        $totalDeferredCents = 0;
        $totalDebitCents = 0;
        $totalCreditCents = 0;

        foreach ($obligations as $index => $ob) {
            $allocatedCents = $allocatedByIndex[$index];
            if ($ob['recognition_type'] === 'point_in_time') {
                $recognizedCents = $elapsedDays >= 1 ? $allocatedCents : 0;
                $effectiveDays = $elapsedDays >= 1 ? 1 : 0;
            } else {
                $effectiveDays = min($elapsedDays, $ob['service_days']);
                $recognizedCents = intdiv($allocatedCents * $effectiveDays, $ob['service_days']);
            }
            $deferredCents = $allocatedCents - $recognizedCents;

            $totalAllocatedCents += $allocatedCents;
            $totalRecognizedCents += $recognizedCents;
            $totalDeferredCents += $deferredCents;

            $schedules[] = [
                'obligation_id' => $ob['obligation_id'],
                'name' => $ob['name'],
                'recognition_type' => $ob['recognition_type'],
                'ssp_cents' => $ob['ssp_cents'],
                'ssp_ratio' => round($ob['ssp_cents'] / $totalSspCents, 6),
                'service_days' => $ob['service_days'],
                'effective_days' => $effectiveDays,
                'allocated_cents' => $allocatedCents,
                'recognized_cents' => $recognizedCents,
                'deferred_cents' => $deferredCents,
            ];

            if ($recognizedCents > 0) {
                $journalLines[] = [
                    'account_code' => '2100',
                    'account_name' => 'Deferred Revenue',
                    'entry_type' => 'DEBIT',
                    'debit_cents' => $recognizedCents,
                    'credit_cents' => 0,
                    'obligation_id' => $ob['obligation_id'],
                    'currency' => $currency,
                ];
                $journalLines[] = [
                    'account_code' => '4000',
                    'account_name' => 'Recognized Revenue',
                    'entry_type' => 'CREDIT',
                    'debit_cents' => 0,
                    'credit_cents' => $recognizedCents,
                    'obligation_id' => $ob['obligation_id'],
                    'currency' => $currency,
                ];
                $totalDebitCents += $recognizedCents;
                $totalCreditCents += $recognizedCents;
            }
        }

        $auditPayload = implode('|', [
            $tenantId,
            $validated['contract_id'],
            $validated['accounting_standard'],
            $currency,
            (string) $totalPriceCents,
            (string) $totalSspCents,
            (string) $elapsedDays,
            (string) $totalAllocatedCents,
            (string) $totalRecognizedCents,
            (string) $totalDeferredCents,
            (string) $totalDebitCents,
            (string) $totalCreditCents,
            $degraded ? 'degraded_preview' : 'gl_posted',
        ]);
        $revrecAuditSha256 = hash_hmac('sha256', $auditPayload, $secret);

        return [
            'contract_version' => $validated['contract_version'],
            'contract_id' => $validated['contract_id'],
            'accounting_standard' => $validated['accounting_standard'],
            'currency' => $currency,
            'total_ssp_cents' => $totalSspCents,
            'total_transaction_price_cents' => $totalPriceCents,
            'total_allocated_cents' => $totalAllocatedCents,
            'total_recognized_cents' => $totalRecognizedCents,
            'total_deferred_cents' => $totalDeferredCents,
            'allocation_conserved' => $totalAllocatedCents === $totalPriceCents,
            'elapsed_days' => $elapsedDays,
            'gl_posted' => ! $degraded,
            'preview_only' => $degraded,
            'obligations' => $schedules,
            'journal_entries' => [
                'balanced' => $totalDebitCents === $totalCreditCents,
                'total_debit_cents' => $totalDebitCents,
                'total_credit_cents' => $totalCreditCents,
                'lines' => $journalLines,
            ],
            'revrec_audit_sha256' => $revrecAuditSha256,
        ];
    }
}
