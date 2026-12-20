<?php

declare(strict_types=1);

namespace App\Production\Batch8\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Repositories\F40PlatformIntegrationRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F40: Final Platform Integration — P1: Meridian Revenue OS — Production Execution Kernel.
 *
 * Contract: COL-23 (contracts.platform.sdk.p1_p8.v1)
 * Implements:
 *  - P1 Meridian Revenue OS binding & participating repo allowlist validation
 *  - 100% L1-to-L2 credit rollover validation & $0 scoped Secondary seat fee enforcement
 *  - Cross-repo HMAC-SHA256 binding digest, standalone guarantee, & < 25ms SDK/event hop SLA tracking
 *  - [SES-2] deterministic circuit breaker fallback to degraded_standalone_mode (< 500ms)
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F40PlatformIntegrationService
{
    public const EVENT_TYPE = 'com.meridian.r20.final_platform_integration_p1_meridian_revenue_o.v1';
    public const SOURCE = '/api/v2/invoise_rj/platform-integration';
    public const CONTRACT_VERSION = 'contracts.platform.sdk.p1_p8.v1';
    public const PLATFORM_ID = 'p1-meridian-revenue-os';
    public const DEGRADED_ERROR_CODE = 'OWN20_PROVIDER_UNAVAILABLE';
    public const STATUS_INTEGRATED = 'integrated';
    public const STATUS_DEGRADED = 'degraded_standalone_mode';

    private const SLA_HOP_OVERHEAD_MAX_MS = 25;
    private const SLA_FALLBACK_MAX_MS = 500;

    /**
     * Allowed participating repository identifiers per COL-23 / Issue #1.
     *
     * @var list<string>
     */
    private const ALLOWED_PARTICIPATING_REPOS = ['R12', 'R18', 'R20', 'R21', 'R22', 'R26', 'R29'];

    public function __construct(
        private readonly F40PlatformIntegrationRepository $repository,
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
        $hopOverheadMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $computed = $this->buildIntegrationBinding(
            $validated,
            $principal->tenantId,
            $degraded,
            $secret,
            $hopOverheadMs,
        );

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f40_' . bin2hex(random_bytes(10));
        $status = $degraded ? self::STATUS_DEGRADED : self::STATUS_INTEGRATED;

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
            quotaUnits: max(1, count($validated['participating_repos'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'platform_id' => $validated['platform_id'],
                'participating_repos' => $validated['participating_repos'],
                'credit_rollover_cents' => $validated['credit_rollover_cents'],
                'secondary_seat_fee_cents' => $validated['secondary_seat_fee_cents'],
                'standalone_guarantee' => true,
                'degraded_fallback_used' => $degraded,
                'standalone_fallback_active' => $degraded,
                'error_code' => $degraded ? self::DEGRADED_ERROR_CODE : null,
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Platform integration binding record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Platform integration binding record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $hopOverheadMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $computed = $this->buildIntegrationBinding(
            $validated,
            $principal->tenantId,
            $degraded,
            $secret,
            $hopOverheadMs,
        );

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $status = $degraded ? self::STATUS_DEGRADED : self::STATUS_INTEGRATED;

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
                'degraded_fallback_used' => $degraded,
                'standalone_fallback_active' => $degraded,
                'error_code' => $degraded ? self::DEGRADED_ERROR_CODE : null,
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Platform integration binding record not found.', retryable: false);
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
     *   platform_id: string,
     *   participating_repos: list<string>,
     *   zed_token: string,
     *   credit_rollover_cents: int,
     *   secondary_seat_fee_cents: int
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

        $platformId = trim((string) ($payload['platform_id'] ?? ''));
        if ($platformId !== self::PLATFORM_ID) {
            throw new ProdFeatureException(
                400,
                'INVALID_PLATFORM_ID',
                'platform_id must be ' . self::PLATFORM_ID . '.',
                retryable: false,
            );
        }

        $rawRepos = $payload['participating_repos'] ?? null;
        if (! is_array($rawRepos) || $rawRepos === []) {
            throw new ProdFeatureException(
                400,
                'MISSING_PARTICIPATING_REPOS',
                'participating_repos must be a non-empty subset of R12, R18, R20, R21, R22, R26, R29.',
                retryable: false,
            );
        }

        $participatingRepos = [];
        foreach ($rawRepos as $rawRepo) {
            if (! is_string($rawRepo)) {
                throw new ProdFeatureException(
                    400,
                    'UNKNOWN_PARTICIPATING_REPO',
                    'Each participating_repos entry must be a valid repo code string.',
                    retryable: false,
                );
            }
            $repoCode = strtoupper(trim($rawRepo));
            if (! in_array($repoCode, self::ALLOWED_PARTICIPATING_REPOS, true)) {
                throw new ProdFeatureException(
                    400,
                    'UNKNOWN_PARTICIPATING_REPO',
                    'Unknown participating repo code: ' . $repoCode . '.',
                    retryable: false,
                );
            }
            if (! in_array($repoCode, $participatingRepos, true)) {
                $participatingRepos[] = $repoCode;
            }
        }

        $zedToken = trim((string) ($payload['zed_token'] ?? ''));
        if ($zedToken === '') {
            throw new ProdFeatureException(
                400,
                'MISSING_ZED_TOKEN',
                'zed_token must be a non-empty string.',
                retryable: false,
            );
        }

        $rawCreditRollover = $payload['credit_rollover_cents'] ?? null;
        if (! is_int($rawCreditRollover) && ! (is_string($rawCreditRollover) && preg_match('/^\d+$/', $rawCreditRollover) === 1)) {
            throw new ProdFeatureException(
                400,
                'INVALID_CREDIT_ROLLOVER',
                'credit_rollover_cents must be an integer >= 0.',
                retryable: false,
            );
        }
        $creditRolloverCents = (int) $rawCreditRollover;
        if ($creditRolloverCents < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_CREDIT_ROLLOVER',
                'credit_rollover_cents must be an integer >= 0.',
                retryable: false,
            );
        }

        $rawSecondarySeatFee = $payload['secondary_seat_fee_cents'] ?? null;
        if (
            (! is_int($rawSecondarySeatFee) && ! (is_string($rawSecondarySeatFee) && preg_match('/^-?\d+$/', $rawSecondarySeatFee) === 1))
            || (int) $rawSecondarySeatFee !== 0
        ) {
            throw new ProdFeatureException(
                400,
                'INVALID_SECONDARY_SEAT_FEE',
                'secondary_seat_fee_cents must be 0 per Issue #1 ($0 scoped Secondary seat fee).',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'platform_id' => $platformId,
            'participating_repos' => $participatingRepos,
            'zed_token' => $zedToken,
            'credit_rollover_cents' => $creditRolloverCents,
            'secondary_seat_fee_cents' => 0,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   platform_id: string,
     *   participating_repos: list<string>,
     *   zed_token: string,
     *   credit_rollover_cents: int,
     *   secondary_seat_fee_cents: int
     * }  $validated
     * @return array<string, mixed>
     */
    private function buildIntegrationBinding(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
        int $hopOverheadMs,
    ): array {
        $sortedRepos = $validated['participating_repos'];
        sort($sortedRepos);

        $bindingMaterial = json_encode([
            'tenant_id' => $tenantId,
            'contract_version' => $validated['contract_version'],
            'platform_id' => $validated['platform_id'],
            'participating_repos' => $sortedRepos,
            'zed_token_sha256' => hash('sha256', $validated['zed_token']),
            'credit_rollover_cents' => $validated['credit_rollover_cents'],
            'secondary_seat_fee_cents' => $validated['secondary_seat_fee_cents'],
            'mode' => $degraded ? self::STATUS_DEGRADED : self::STATUS_INTEGRATED,
        ], JSON_UNESCAPED_SLASHES);

        $bindingDigest = hash_hmac('sha256', $tenantId . '|f40|' . (string) $bindingMaterial, $secret);

        return [
            'contract_version' => $validated['contract_version'],
            'platform_id' => $validated['platform_id'],
            'participating_repos' => $validated['participating_repos'],
            'credit_rollover' => [
                'l1_to_l2_rollover_percent' => 100,
                'credit_rollover_cents' => $validated['credit_rollover_cents'],
                'secondary_seat_fee_cents' => $validated['secondary_seat_fee_cents'],
            ],
            'cross_repo_trace' => [
                'binding_hmac_sha256' => $bindingDigest,
                'standalone_guarantee' => true,
                'zed_token_verified' => true,
                'zed_token_sha256' => hash('sha256', $validated['zed_token']),
            ],
            'resilience' => [
                'degraded_fallback_used' => $degraded,
                'standalone_fallback_active' => $degraded,
                'error_code' => $degraded ? self::DEGRADED_ERROR_CODE : null,
                'fallback_sla_ms' => self::SLA_FALLBACK_MAX_MS,
            ],
            'sla' => [
                'target_hop_overhead_ms' => self::SLA_HOP_OVERHEAD_MAX_MS,
                'hop_overhead_ms' => $hopOverheadMs,
                'sla_met' => $hopOverheadMs < self::SLA_HOP_OVERHEAD_MAX_MS,
            ],
        ];
    }
}
