<?php

declare(strict_types=1);

namespace App\Production\Batch16\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Repositories\F79OpenWeightAiModelsRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F79: Open-Weight AI Model Research & Registry — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Weight-license quarantine gate rejecting non-commercial traps with 400 QUARANTINED_NON_COMMERCIAL_MODEL
 *  - Approved commercial-safe open-weight model registry (400 UNKNOWN_MODEL_ID for unlisted models)
 *  - Mandatory Qwen3Guard outbound collections safety gate (400 QWEN3_GUARD_REQUIRED)
 *  - GPU tier unit economics & combo sizing vs proprietary baseline (2000 cents/1k)
 *  - [SES-2] deterministic CPU-only fallback (chronos-2 + lightgbm) when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F79OpenWeightAiModelsService
{
    public const EVENT_TYPE = 'com.meridian.r20.open_weight_ai_model_research.v1';
    public const SOURCE = '/api/v2/invoise_rj/open-weight-ai-models';
    public const CONTRACT_VERSION = 'internal.core.v1';
    public const PROPRIETARY_BASELINE_CENTS_PER_1K = 2000;

    /** @var array<int, string> */
    private const QUARANTINED_MODELS = [
        'tabpfn-2.5',
        'tabpfn-3.0',
        'tabpfn-3.5',
        'timesfm-3.0',
        'moirai-2.0',
    ];

    /** @var array<string, string> */
    private const APPROVED_MODELS = [
        'granite-docling-v2-500m' => 'Apache-2.0',
        'granite-docling-v2-2b' => 'Apache-2.0',
        'paddleocr-vl' => 'Apache-2.0',
        'chronos-2' => 'Apache-2.0',
        'tabpfn-2' => 'Apache-2.0',
        'lightgbm' => 'MIT',
        'qwen3-8b' => 'Apache-2.0',
        'qwen3-30b-a3b' => 'Apache-2.0',
        'qwen3guard-stream' => 'Apache-2.0',
    ];

    /** @var array<string, int> */
    private const GPU_TIER_CENTS_PER_1K = [
        'budget_l4' => 15,
        'balanced_a40' => 25,
        'enterprise_l40s' => 35,
    ];

    public function __construct(
        private readonly F79OpenWeightAiModelsRepository $repository,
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
        $computed = $this->evaluateModelRegistry($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f79_' . bin2hex(random_bytes(10));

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
                'deployment_id' => $validated['deployment_id'],
                'model_id' => $computed['model_id'],
                'commercial_safe' => $computed['commercial_safe'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Open-weight AI model registry record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Open-weight AI model registry record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->evaluateModelRegistry($validated, $principal->tenantId, $degraded);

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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Open-weight AI model registry record not found.', retryable: false);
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
     *   deployment_id: string,
     *   model_id: string,
     *   gpu_tier: string,
     *   monthly_invoice_volume: int,
     *   qwen3_guard_enabled: bool
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $deploymentId = trim((string) ($payload['deployment_id'] ?? ''));
        $modelId = strtolower(trim((string) ($payload['model_id'] ?? '')));
        $gpuTier = strtolower(trim((string) ($payload['gpu_tier'] ?? '')));
        $monthlyVolume = is_numeric($payload['monthly_invoice_volume'] ?? null) ? (int) $payload['monthly_invoice_volume'] : 0;
        $qwen3GuardEnabled = filter_var($payload['qwen3_guard_enabled'] ?? false, FILTER_VALIDATE_BOOLEAN);

        if ($deploymentId === '' || $modelId === '' || ! array_key_exists($gpuTier, self::GPU_TIER_CENTS_PER_1K) || $monthlyVolume <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_MODEL_REGISTRY_INPUT',
                'deployment_id, model_id, gpu_tier (budget_l4|balanced_a40|enterprise_l40s), and monthly_invoice_volume > 0 are required.',
                retryable: false,
            );
        }

        if (in_array($modelId, self::QUARANTINED_MODELS, true)) {
            throw new ProdFeatureException(
                400,
                'QUARANTINED_NON_COMMERCIAL_MODEL',
                'Model ' . $modelId . ' is quarantined under non-commercial weight license restrictions.',
                retryable: false,
            );
        }

        if (! array_key_exists($modelId, self::APPROVED_MODELS)) {
            throw new ProdFeatureException(
                400,
                'UNKNOWN_MODEL_ID',
                'Model ' . $modelId . ' is not in the approved commercial-safe open-weight model registry.',
                retryable: false,
            );
        }

        if (! $qwen3GuardEnabled) {
            throw new ProdFeatureException(
                400,
                'QWEN3_GUARD_REQUIRED',
                'qwen3_guard_enabled must be true to satisfy the mandatory outbound collections safety gate.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'deployment_id' => $deploymentId,
            'model_id' => $modelId,
            'gpu_tier' => $gpuTier,
            'monthly_invoice_volume' => $monthlyVolume,
            'qwen3_guard_enabled' => $qwen3GuardEnabled,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   deployment_id: string,
     *   model_id: string,
     *   gpu_tier: string,
     *   monthly_invoice_volume: int,
     *   qwen3_guard_enabled: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function evaluateModelRegistry(array $validated, string $tenantId, bool $degraded): array
    {
        $volumeThousands = (int) ceil($validated['monthly_invoice_volume'] / 1000);
        $proprietaryBaselineCents = $volumeThousands * self::PROPRIETARY_BASELINE_CENTS_PER_1K;

        if ($degraded) {
            $cpuEstimatedCostCents = 0;
            $grossMarginBps = 10000;

            return [
                'contract_version' => $validated['contract_version'],
                'status' => 'degraded_cpu_only_stack',
                'deployment_id' => $validated['deployment_id'],
                'model_id' => 'chronos-2+lightgbm',
                'selected_models' => ['chronos-2', 'lightgbm'],
                'execution_mode' => 'cpu_only',
                'gpu_tier' => 'cpu_only',
                'monthly_invoice_volume' => $validated['monthly_invoice_volume'],
                'estimated_monthly_cost_cents' => $cpuEstimatedCostCents,
                'proprietary_baseline_cents' => $proprietaryBaselineCents,
                'gross_margin_bps' => $grossMarginBps,
                'weight_license' => 'Apache-2.0 / MIT',
                'commercial_safe' => true,
                'qwen3_guard_enabled' => true,
                'degraded_fallback_used' => true,
                'registry_sha256' => hash('sha256', $tenantId . '|' . $validated['deployment_id'] . '|degraded_cpu_only_stack'),
            ];
        }

        $costPer1k = self::GPU_TIER_CENTS_PER_1K[$validated['gpu_tier']];
        $estimatedMonthlyCostCents = $volumeThousands * $costPer1k;
        $grossMarginBps = (int) round((($proprietaryBaselineCents - $estimatedMonthlyCostCents) / $proprietaryBaselineCents) * 10000);
        $weightLicense = self::APPROVED_MODELS[$validated['model_id']];

        return [
            'contract_version' => $validated['contract_version'],
            'status' => 'commercial_model_stack_approved',
            'deployment_id' => $validated['deployment_id'],
            'model_id' => $validated['model_id'],
            'selected_models' => [$validated['model_id'], 'qwen3guard-stream'],
            'execution_mode' => 'gpu_' . $validated['gpu_tier'],
            'gpu_tier' => $validated['gpu_tier'],
            'monthly_invoice_volume' => $validated['monthly_invoice_volume'],
            'estimated_monthly_cost_cents' => $estimatedMonthlyCostCents,
            'proprietary_baseline_cents' => $proprietaryBaselineCents,
            'gross_margin_bps' => $grossMarginBps,
            'weight_license' => $weightLicense,
            'commercial_safe' => true,
            'qwen3_guard_enabled' => true,
            'degraded_fallback_used' => false,
            'registry_sha256' => hash('sha256', $tenantId . '|' . $validated['deployment_id'] . '|' . $validated['model_id'] . '|' . $validated['gpu_tier']),
        ];
    }
}
