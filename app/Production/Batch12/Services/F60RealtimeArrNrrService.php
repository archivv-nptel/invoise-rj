<?php

declare(strict_types=1);

namespace App\Production\Batch12\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Repositories\F60RealtimeArrNrrRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F60: Real-Time SaaS ARR/NRR/Deferred-Rev Engine — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - MRR movement & constant-currency validation (400 INVALID_MRR_MOVEMENTS)
 *  - Audit-exact ARR waterfall, NRR/GRR basis points, and spot vs constant-currency FX variance
 *  - Deferred & recognized revenue tracking with SLA reporting (target_ms = 300)
 *  - [SES-2] deterministic fallback when tenant degrades: snapshot without constant-currency FX reconciliation
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F60RealtimeArrNrrService
{
    public const EVENT_TYPE = 'com.meridian.r20.real_time_saas_arr_nrr_deferred_rev_engine.v1';
    public const SOURCE = '/api/v2/invoise_rj/real-time-saas-arr-nrr-deferred-rev-engine';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const SLA_TARGET_MS = 300;

    public function __construct(
        private readonly F60RealtimeArrNrrRepository $repository,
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
        $measuredMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $computed = $this->computeArrWaterfall($validated, $principal->tenantId, $degraded, $measuredMs);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $recordId = 'f60_' . bin2hex(random_bytes(10));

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
            latencyMs: $measuredMs,
            quotaUnits: 1,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'period_label' => $validated['period_label'],
                'ending_arr_cents' => $computed['ending_arr_cents'],
                'nrr_bps' => $computed['nrr_bps'],
                'grr_bps' => $computed['grr_bps'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Real-time ARR/NRR record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Real-time ARR/NRR record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $measuredMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $computed = $this->computeArrWaterfall($validated, $principal->tenantId, $degraded, $measuredMs);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: (string) $computed['status'],
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $measuredMs,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            [
                'status' => $updated['status'],
                'version' => $updated['version'],
                'period_label' => $validated['period_label'],
                'ending_arr_cents' => $computed['ending_arr_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Real-time ARR/NRR record not found.', retryable: false);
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
     *   period_label: string,
     *   reporting_currency: string,
     *   starting_mrr_cents: int,
     *   new_mrr_cents: int,
     *   expansion_mrr_cents: int,
     *   contraction_mrr_cents: int,
     *   churn_mrr_cents: int,
     *   deferred_revenue_cents: int,
     *   recognized_revenue_cents: int,
     *   spot_fx_rate_micros: int,
     *   constant_fx_rate_micros: int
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

        $periodLabel = trim((string) ($payload['period_label'] ?? ''));
        $reportingCurrency = strtoupper(trim((string) ($payload['reporting_currency'] ?? '')));

        if (! preg_match('/^\d{4}-(0[1-9]|1[0-2])$/', $periodLabel) || ! preg_match('/^[A-Z]{3}$/', $reportingCurrency)) {
            throw new ProdFeatureException(
                400,
                'INVALID_MRR_MOVEMENTS',
                'period_label (YYYY-MM) and 3-letter ISO reporting_currency are required.',
                retryable: false,
            );
        }

        $starting = $this->parseIntField($payload, 'starting_mrr_cents', 1);
        $new = $this->parseIntField($payload, 'new_mrr_cents', 0);
        $expansion = $this->parseIntField($payload, 'expansion_mrr_cents', 0);
        $contraction = $this->parseIntField($payload, 'contraction_mrr_cents', 0);
        $churn = $this->parseIntField($payload, 'churn_mrr_cents', 0);
        $deferred = $this->parseIntField($payload, 'deferred_revenue_cents', 0);
        $recognized = $this->parseIntField($payload, 'recognized_revenue_cents', 0);
        $spotFxMicros = $this->parseIntField($payload, 'spot_fx_rate_micros', 1);
        $constantFxMicros = $this->parseIntField($payload, 'constant_fx_rate_micros', 1);

        if (($contraction + $churn) > $starting) {
            throw new ProdFeatureException(
                400,
                'INVALID_MRR_MOVEMENTS',
                'contraction_mrr_cents + churn_mrr_cents cannot exceed starting_mrr_cents.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'period_label' => $periodLabel,
            'reporting_currency' => $reportingCurrency,
            'starting_mrr_cents' => $starting,
            'new_mrr_cents' => $new,
            'expansion_mrr_cents' => $expansion,
            'contraction_mrr_cents' => $contraction,
            'churn_mrr_cents' => $churn,
            'deferred_revenue_cents' => $deferred,
            'recognized_revenue_cents' => $recognized,
            'spot_fx_rate_micros' => $spotFxMicros,
            'constant_fx_rate_micros' => $constantFxMicros,
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function parseIntField(array $payload, string $field, int $min): int
    {
        if (! isset($payload[$field]) || (! is_int($payload[$field]) && ! is_numeric($payload[$field]))) {
            throw new ProdFeatureException(
                400,
                'INVALID_MRR_MOVEMENTS',
                $field . ' must be an integer >= ' . $min . '.',
                retryable: false,
            );
        }

        if (is_string($payload[$field]) && ! preg_match('/^-?\d+$/', trim($payload[$field]))) {
            throw new ProdFeatureException(
                400,
                'INVALID_MRR_MOVEMENTS',
                $field . ' must be an integer >= ' . $min . '.',
                retryable: false,
            );
        }

        if (is_float($payload[$field])) {
            throw new ProdFeatureException(
                400,
                'INVALID_MRR_MOVEMENTS',
                $field . ' must be an integer >= ' . $min . '.',
                retryable: false,
            );
        }

        $value = (int) $payload[$field];
        if ($value < $min) {
            throw new ProdFeatureException(
                400,
                'INVALID_MRR_MOVEMENTS',
                $field . ' must be >= ' . $min . '.',
                retryable: false,
            );
        }

        return $value;
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   period_label: string,
     *   reporting_currency: string,
     *   starting_mrr_cents: int,
     *   new_mrr_cents: int,
     *   expansion_mrr_cents: int,
     *   contraction_mrr_cents: int,
     *   churn_mrr_cents: int,
     *   deferred_revenue_cents: int,
     *   recognized_revenue_cents: int,
     *   spot_fx_rate_micros: int,
     *   constant_fx_rate_micros: int
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeArrWaterfall(array $validated, string $tenantId, bool $degraded, int $measuredMs): array
    {
        $starting = $validated['starting_mrr_cents'];
        $new = $validated['new_mrr_cents'];
        $expansion = $validated['expansion_mrr_cents'];
        $contraction = $validated['contraction_mrr_cents'];
        $churn = $validated['churn_mrr_cents'];
        $spotFxMicros = $validated['spot_fx_rate_micros'];
        $constantFxMicros = $validated['constant_fx_rate_micros'];

        $endingMrr = $starting + $new + $expansion - $contraction - $churn;
        $endingArr = $endingMrr * 12;
        $spotReportingArr = intdiv($endingArr * $spotFxMicros + 500000, 1000000);
        $constantCurrencyArr = intdiv($endingArr * $constantFxMicros + 500000, 1000000);
        $fxVarianceArr = $spotReportingArr - $constantCurrencyArr;

        $nrrBps = intdiv(($starting + $expansion - $contraction - $churn) * 10000, $starting);
        $grrBps = intdiv(($starting - $contraction - $churn) * 10000, $starting);

        $sla = [
            'target_ms' => self::SLA_TARGET_MS,
            'measured_ms' => $measuredMs,
            'sla_met' => $measuredMs <= self::SLA_TARGET_MS,
        ];

        $bridgeMaterial = implode('|', [
            $tenantId,
            $validated['period_label'],
            $validated['reporting_currency'],
            (string) $starting,
            (string) $new,
            (string) $expansion,
            (string) $contraction,
            (string) $churn,
            (string) $endingArr,
            (string) $nrrBps,
            (string) $grrBps,
            $degraded ? 'degraded' : (string) $constantCurrencyArr,
        ]);

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'status' => 'degraded_snapshot_only',
                'period_label' => $validated['period_label'],
                'reporting_currency' => $validated['reporting_currency'],
                'ending_mrr_cents' => $endingMrr,
                'ending_arr_cents' => $endingArr,
                'spot_reporting_arr_cents' => $spotReportingArr,
                'constant_currency_arr_cents' => null,
                'fx_variance_arr_cents' => null,
                'fx_reconciliation_performed' => false,
                'nrr_bps' => $nrrBps,
                'grr_bps' => $grrBps,
                'deferred_revenue_cents' => $validated['deferred_revenue_cents'],
                'recognized_revenue_cents' => $validated['recognized_revenue_cents'],
                'degraded_fallback_used' => true,
                'sla' => $sla,
                'arr_bridge_sha256' => hash('sha256', $bridgeMaterial),
            ];
        }

        return [
            'contract_version' => $validated['contract_version'],
            'status' => 'computed',
            'period_label' => $validated['period_label'],
            'reporting_currency' => $validated['reporting_currency'],
            'ending_mrr_cents' => $endingMrr,
            'ending_arr_cents' => $endingArr,
            'spot_reporting_arr_cents' => $spotReportingArr,
            'constant_currency_arr_cents' => $constantCurrencyArr,
            'fx_variance_arr_cents' => $fxVarianceArr,
            'fx_reconciliation_performed' => true,
            'nrr_bps' => $nrrBps,
            'grr_bps' => $grrBps,
            'deferred_revenue_cents' => $validated['deferred_revenue_cents'],
            'recognized_revenue_cents' => $validated['recognized_revenue_cents'],
            'degraded_fallback_used' => false,
            'sla' => $sla,
            'arr_bridge_sha256' => hash('sha256', $bridgeMaterial),
        ];
    }
}
