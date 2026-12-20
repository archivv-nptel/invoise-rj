<?php

declare(strict_types=1);

namespace App\Production\Batch3\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Repositories\F15CiQualitySuiteRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F15: Automated Contract, Load & Regression CI Suite — Production Execution Kernel.
 *
 * Implements:
 *  - Core-Unique (internal.core.v1) strict schema validation
 *  - Pact / OpenAPI Schema Drift Detector (removed fields, changed field types, newly required fields)
 *  - Property-Based IDOR Fuzzing Evaluator (flags cross-tenant 200/201 responses as critical IDOR breaches)
 *  - Hermetic Fixture & SLA Budget Evaluator (480s / <8 min SLA ceiling & zero skipped tests gate)
 *  - Deterministic overall gate_status (passed | failed) + SHA-256 snapshot digest
 *  - [SES-2] deterministic fallback when tenant is degraded (static contract + IDOR matrix only; load stage skipped)
 *  - Live SQL persistence with Idempotency-Key deduplication, optimistic locking (409), & immutable quota ledger
 */
final class F15CiQualitySuiteService
{
    public const EVENT_TYPE = 'com.meridian.r20.automated_contract_load_regression_ci_suite.v1';
    public const SOURCE = '/api/v2/invoise_rj/automated-contract-load-regression-ci-suite';
    public const CONTRACT_VERSION = 'internal.core.v1';
    public const MAX_PIPELINE_RUNTIME_SECONDS = 480;

    public function __construct(
        private readonly F15CiQualitySuiteRepository $repository,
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

        $validated = $this->validatePayload($payload, $principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->evaluateCiQualitySuite($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f15_' . bin2hex(random_bytes(10));
        $status = $degraded
            ? ($computed['gate_status'] . '_degraded')
            : $computed['gate_status'];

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
            quotaUnits: max(1, count($validated['idor_probes'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'pipeline_run_id' => $validated['pipeline_run_id'],
                'gate_status' => $computed['gate_status'],
                'contract_passed' => $computed['contract_passed'],
                'idor_passed' => $computed['idor_passed'],
                'sla_passed' => $computed['sla_passed'],
                'zero_skipped_passed' => $computed['zero_skipped_passed'],
                'snapshot_digest_sha256' => $computed['snapshot_digest_sha256'],
                'degraded_fallback_used' => $degraded,
                'load_stage_skipped_degraded' => $computed['load_stage_skipped_degraded'],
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
            throw new ProdFeatureException(404, 'NOT_FOUND', 'CI quality snapshot record not found.', retryable: false);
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

        $existing = $this->repository->findById($principal->tenantId, $id, includeDeleted: true);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'CI quality snapshot record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload, $principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->evaluateCiQualitySuite($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $status = $degraded
            ? ($computed['gate_status'] . '_degraded')
            : $computed['gate_status'];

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
                'gate_status' => $computed['gate_status'],
                'snapshot_digest_sha256' => $computed['snapshot_digest_sha256'],
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array{id: string, deleted: bool, quota_units_preserved: int}
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        if (! $this->repository->softDelete($principal->tenantId, $id)) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'CI quality snapshot record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_units_preserved' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Strict internal.core.v1 contract validation.
     *
     * @param  array<string, mixed>  $payload
     * @return array{
     *     contract_version: string,
     *     tenant_id: string,
     *     pipeline_run_id: string,
     *     git_sha: string,
     *     baseline_schema: array<string, array{type: string, required: bool}>,
     *     candidate_schema: array<string, array{type: string, required: bool}>,
     *     idor_probes: array<int, array{actor_tenant: string, resource_tenant: string, action: string, observed_status: int}>,
     *     runtime_seconds: float,
     *     skipped_tests: int,
     *     load_profile: array{vus: int, p95_ms: float, error_rate: float}
     * }
     */
    private function validatePayload(array $payload, string $tenantId): array
    {
        $contractVersion = isset($payload['contract_version']) && is_string($payload['contract_version'])
            ? trim($payload['contract_version'])
            : self::CONTRACT_VERSION;

        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CONTRACT_VERSION',
                sprintf('Only %s contract schema is supported.', self::CONTRACT_VERSION),
                retryable: false,
            );
        }

        $pipelineRunId = isset($payload['pipeline_run_id']) && is_string($payload['pipeline_run_id'])
            ? trim($payload['pipeline_run_id'])
            : '';
        if ($pipelineRunId === '' || strlen($pipelineRunId) > 128) {
            throw new ProdFeatureException(400, 'INVALID_PIPELINE_RUN_ID', 'pipeline_run_id is required (1..128 chars).', retryable: false);
        }

        $gitSha = isset($payload['git_sha']) && is_string($payload['git_sha'])
            ? strtolower(trim($payload['git_sha']))
            : '0000000';
        if (! preg_match('/^[0-9a-f]{7,64}$/', $gitSha)) {
            throw new ProdFeatureException(400, 'INVALID_GIT_SHA', 'git_sha must be 7..64 lowercase hexadecimal characters.', retryable: false);
        }

        $baselineRaw = $payload['baseline_schema'] ?? null;
        if (! is_array($baselineRaw) || count($baselineRaw) === 0 || count($baselineRaw) > 500) {
            throw new ProdFeatureException(400, 'INVALID_BASELINE_SCHEMA', 'baseline_schema must be a non-empty field map (1..500 fields).', retryable: false);
        }
        $baselineSchema = $this->normalizeSchemaMap($baselineRaw, 'baseline_schema');

        $candidateRaw = $payload['candidate_schema'] ?? null;
        if (! is_array($candidateRaw) || count($candidateRaw) > 500) {
            throw new ProdFeatureException(400, 'INVALID_CANDIDATE_SCHEMA', 'candidate_schema must be a field map (0..500 fields).', retryable: false);
        }
        $candidateSchema = $this->normalizeSchemaMap($candidateRaw, 'candidate_schema');

        $idorProbesRaw = $payload['idor_probes'] ?? null;
        if (! is_array($idorProbesRaw) || count($idorProbesRaw) === 0 || count($idorProbesRaw) > 1000) {
            throw new ProdFeatureException(400, 'INVALID_IDOR_PROBES', 'idor_probes must contain 1..1000 probe entries.', retryable: false);
        }

        $normalizedProbes = [];
        foreach ($idorProbesRaw as $idx => $probe) {
            if (! is_array($probe)) {
                throw new ProdFeatureException(400, 'INVALID_IDOR_PROBE', "IDOR probe at index {$idx} must be an object.", retryable: false);
            }
            $actorTenant = isset($probe['actor_tenant']) && is_string($probe['actor_tenant']) ? trim($probe['actor_tenant']) : '';
            $resourceTenant = isset($probe['resource_tenant']) && is_string($probe['resource_tenant']) ? trim($probe['resource_tenant']) : '';
            $action = isset($probe['action']) && is_string($probe['action']) ? trim($probe['action']) : '';
            $observedStatus = isset($probe['observed_status']) && is_numeric($probe['observed_status']) ? (int) $probe['observed_status'] : 0;

            if ($actorTenant === '' || $resourceTenant === '' || $action === '' || $observedStatus < 100 || $observedStatus > 599) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_IDOR_PROBE',
                    "IDOR probe at index {$idx} requires actor_tenant, resource_tenant, action, and HTTP observed_status (100..599).",
                    retryable: false,
                );
            }

            $normalizedProbes[] = [
                'actor_tenant' => $actorTenant,
                'resource_tenant' => $resourceTenant,
                'action' => $action,
                'observed_status' => $observedStatus,
            ];
        }

        if (! isset($payload['runtime_seconds']) || ! is_numeric($payload['runtime_seconds'])) {
            throw new ProdFeatureException(400, 'INVALID_RUNTIME_SECONDS', 'runtime_seconds is required and must be a non-negative number.', retryable: false);
        }
        $runtimeSeconds = round((float) $payload['runtime_seconds'], 3);
        if ($runtimeSeconds < 0.0) {
            throw new ProdFeatureException(400, 'INVALID_RUNTIME_SECONDS', 'runtime_seconds must be >= 0.', retryable: false);
        }

        $skippedRaw = $payload['skipped_tests'] ?? 0;
        if (! is_numeric($skippedRaw) || (int) $skippedRaw < 0) {
            throw new ProdFeatureException(400, 'INVALID_SKIPPED_TESTS', 'skipped_tests must be a non-negative integer.', retryable: false);
        }
        $skippedTests = (int) $skippedRaw;

        $loadRaw = is_array($payload['load_profile'] ?? null) ? $payload['load_profile'] : [];
        $vus = isset($loadRaw['vus']) && is_numeric($loadRaw['vus']) ? max(1, (int) $loadRaw['vus']) : 50;
        $p95Ms = isset($loadRaw['p95_ms']) && is_numeric($loadRaw['p95_ms']) ? max(0.0, round((float) $loadRaw['p95_ms'], 2)) : 120.0;
        $errorRate = isset($loadRaw['error_rate']) && is_numeric($loadRaw['error_rate']) ? max(0.0, round((float) $loadRaw['error_rate'], 6)) : 0.0;

        return [
            'contract_version' => $contractVersion,
            'tenant_id' => $tenantId,
            'pipeline_run_id' => $pipelineRunId,
            'git_sha' => $gitSha,
            'baseline_schema' => $baselineSchema,
            'candidate_schema' => $candidateSchema,
            'idor_probes' => $normalizedProbes,
            'runtime_seconds' => $runtimeSeconds,
            'skipped_tests' => $skippedTests,
            'load_profile' => [
                'vus' => $vus,
                'p95_ms' => $p95Ms,
                'error_rate' => $errorRate,
            ],
        ];
    }

    /**
     * @param  array<mixed, mixed>  $raw
     * @return array<string, array{type: string, required: bool}>
     */
    private function normalizeSchemaMap(array $raw, string $label): array
    {
        $normalized = [];
        foreach ($raw as $field => $spec) {
            if (! is_string($field) || trim($field) === '' || ! is_array($spec)) {
                throw new ProdFeatureException(400, 'INVALID_SCHEMA_FIELD', "{$label} entries must map non-empty field names to {type, required}.", retryable: false);
            }

            $type = isset($spec['type']) && is_string($spec['type']) ? strtolower(trim($spec['type'])) : '';
            if ($type === '' || ! array_key_exists('required', $spec) || ! is_bool($spec['required'])) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_SCHEMA_FIELD',
                    "{$label}.{$field} requires string 'type' and boolean 'required'.",
                    retryable: false,
                );
            }

            $normalized[trim($field)] = [
                'type' => $type,
                'required' => $spec['required'],
            ];
        }

        ksort($normalized);

        return $normalized;
    }

    /**
     * Executes Pact/OpenAPI schema drift detection, property-based IDOR fuzzing evaluation,
     * hermetic fixture & 480s SLA budget gating, [SES-2] degraded fallback, and SHA-256 snapshot digest.
     *
     * @param  array{
     *     contract_version: string,
     *     tenant_id: string,
     *     pipeline_run_id: string,
     *     git_sha: string,
     *     baseline_schema: array<string, array{type: string, required: bool}>,
     *     candidate_schema: array<string, array{type: string, required: bool}>,
     *     idor_probes: array<int, array{actor_tenant: string, resource_tenant: string, action: string, observed_status: int}>,
     *     runtime_seconds: float,
     *     skipped_tests: int,
     *     load_profile: array{vus: int, p95_ms: float, error_rate: float}
     * }  $validated
     * @return array<string, mixed>
     */
    private function evaluateCiQualitySuite(array $validated, string $tenantId, bool $degraded): array
    {
        // 1. Pact / OpenAPI Schema Drift Detector
        $baseline = $validated['baseline_schema'];
        $candidate = $validated['candidate_schema'];

        /** @var array<int, array<string, mixed>> $breakingDrifts */
        $breakingDrifts = [];
        /** @var array<int, array<string, mixed>> $nonBreakingChanges */
        $nonBreakingChanges = [];

        foreach ($baseline as $field => $baseSpec) {
            if (! array_key_exists($field, $candidate)) {
                $breakingDrifts[] = [
                    'field' => $field,
                    'reason' => 'field_removed',
                    'baseline_type' => $baseSpec['type'],
                    'baseline_required' => $baseSpec['required'],
                ];
                continue;
            }

            $candSpec = $candidate[$field];
            if ($baseSpec['type'] !== $candSpec['type']) {
                $breakingDrifts[] = [
                    'field' => $field,
                    'reason' => 'type_changed',
                    'baseline_type' => $baseSpec['type'],
                    'candidate_type' => $candSpec['type'],
                ];
            }

            if (! $baseSpec['required'] && $candSpec['required']) {
                $breakingDrifts[] = [
                    'field' => $field,
                    'reason' => 'newly_required',
                    'baseline_required' => false,
                    'candidate_required' => true,
                ];
            } elseif ($baseSpec['required'] && ! $candSpec['required']) {
                $nonBreakingChanges[] = [
                    'field' => $field,
                    'reason' => 'relaxed_to_optional',
                ];
            }
        }

        foreach ($candidate as $field => $candSpec) {
            if (array_key_exists($field, $baseline)) {
                continue;
            }

            if ($candSpec['required']) {
                $breakingDrifts[] = [
                    'field' => $field,
                    'reason' => 'newly_required',
                    'candidate_type' => $candSpec['type'],
                    'candidate_required' => true,
                ];
            } else {
                $nonBreakingChanges[] = [
                    'field' => $field,
                    'reason' => 'optional_field_added',
                    'candidate_type' => $candSpec['type'],
                ];
            }
        }

        $contractPassed = count($breakingDrifts) === 0;

        // 2. Property-Based IDOR Fuzzing Evaluator
        /** @var array<int, array<string, mixed>> $idorBreaches */
        $idorBreaches = [];
        $crossTenantProbesChecked = 0;

        foreach ($validated['idor_probes'] as $probe) {
            $isCrossTenant = $probe['actor_tenant'] !== $probe['resource_tenant'];
            if (! $isCrossTenant) {
                continue;
            }

            $crossTenantProbesChecked++;
            $observed = $probe['observed_status'];
            if ($observed === 200 || $observed === 201) {
                $idorBreaches[] = [
                    'severity' => 'critical',
                    'reason' => 'cross_tenant_idor_breach',
                    'actor_tenant' => $probe['actor_tenant'],
                    'resource_tenant' => $probe['resource_tenant'],
                    'action' => $probe['action'],
                    'observed_status' => $observed,
                    'expected_statuses' => [403, 404],
                ];
            }
        }

        $idorPassed = count($idorBreaches) === 0;

        // 3. Hermetic Fixture & SLA Budget Evaluator (< 8 min / 480s SLA & zero skipped tests)
        $runtimeSeconds = $validated['runtime_seconds'];
        $skippedTests = $validated['skipped_tests'];
        $slaPassed = $runtimeSeconds <= (float) self::MAX_PIPELINE_RUNTIME_SECONDS;
        $zeroSkippedPassed = $skippedTests === 0;
        $hermeticPassed = $slaPassed && $zeroSkippedPassed;

        // 4. [SES-2] Deterministic fallback: static contract + IDOR matrix only; load stage skipped
        $loadStageSkippedDegraded = $degraded;
        $loadStage = $degraded
            ? [
                'executed' => false,
                'skipped_degraded' => true,
                'mode' => 'static_contract_and_idor_only',
            ]
            : [
                'executed' => true,
                'skipped_degraded' => false,
                'mode' => 'full_contract_idor_and_load_suite',
                'vus' => $validated['load_profile']['vus'],
                'p95_ms' => $validated['load_profile']['p95_ms'],
                'error_rate' => $validated['load_profile']['error_rate'],
            ];

        $gateStatus = ($contractPassed && $idorPassed && $hermeticPassed) ? 'passed' : 'failed';

        $canonicalSnapshot = [
            'contract_version' => $validated['contract_version'],
            'tenant_id' => $tenantId,
            'pipeline_run_id' => $validated['pipeline_run_id'],
            'git_sha' => $validated['git_sha'],
            'gate_status' => $gateStatus,
            'contract_passed' => $contractPassed,
            'breaking_drifts' => $breakingDrifts,
            'idor_passed' => $idorPassed,
            'idor_breaches' => $idorBreaches,
            'sla_passed' => $slaPassed,
            'zero_skipped_passed' => $zeroSkippedPassed,
            'runtime_seconds' => $runtimeSeconds,
            'skipped_tests' => $skippedTests,
            'degraded_fallback_used' => $degraded,
            'load_stage_skipped_degraded' => $loadStageSkippedDegraded,
        ];

        $snapshotDigest = InvoiseCrypto::sha256Hex(json_encode($canonicalSnapshot, JSON_THROW_ON_ERROR));

        return [
            'contract_version' => $validated['contract_version'],
            'pipeline_run_id' => $validated['pipeline_run_id'],
            'git_sha' => $validated['git_sha'],
            'gate_status' => $gateStatus,
            'contract_passed' => $contractPassed,
            'breaking_drifts' => $breakingDrifts,
            'non_breaking_changes' => $nonBreakingChanges,
            'idor_passed' => $idorPassed,
            'idor_breaches' => $idorBreaches,
            'cross_tenant_probes_checked' => $crossTenantProbesChecked,
            'sla_budget_seconds' => self::MAX_PIPELINE_RUNTIME_SECONDS,
            'runtime_seconds' => $runtimeSeconds,
            'sla_passed' => $slaPassed,
            'skipped_tests' => $skippedTests,
            'zero_skipped_passed' => $zeroSkippedPassed,
            'hermetic_passed' => $hermeticPassed,
            'load_stage' => $loadStage,
            'degraded_fallback_used' => $degraded,
            'load_stage_skipped_degraded' => $loadStageSkippedDegraded,
            'snapshot_digest_sha256' => $snapshotDigest,
        ];
    }
}
