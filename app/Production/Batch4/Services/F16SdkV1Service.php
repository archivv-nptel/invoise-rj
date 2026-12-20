<?php

declare(strict_types=1);

namespace App\Production\Batch4\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Repositories\F16SdkV1Repository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F16: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Schema-first contract freezing with SHA-256 OpenAPI/gRPC digest pinning
 *  - Scoped API key grant issuance (stores SHA-256 key hash + prefix ONLY — NEVER plaintext key)
 *  - Typed SDK bundle descriptor generation (`typescript`, `php`, `python`, `go`)
 *  - Server-measured gateway auth + validation latency tracking against < 15ms SLA
 *  - [SES-2] deterministic cached manifest fallback when registry/codegen is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F16SdkV1Service
{
    public const EVENT_TYPE = 'com.meridian.r20.frozen_v1_0_openapi_grpc_typed_client_sdks.v1';
    public const SOURCE = '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /** @var array<int, string> */
    private const ALLOWED_TARGETS = ['typescript', 'php', 'python', 'go'];

    /** @var array<int, string> */
    private const ALLOWED_SCOPES = ['billing:read', 'billing:write', 'sdk:read', 'sdk:write', 'admin'];

    public function __construct(
        private readonly F16SdkV1Repository $repository,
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

        $validated = $this->validateAndSanitize($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->buildGrantAndManifest($validated, $principal->tenantId, $degraded, $startedAt);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f16_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'frozen_degraded' : 'active',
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
                'sdk_target' => $validated['sdk_target'],
                'api_version' => $validated['api_version'],
                'key_sha256_prefix' => $computed['api_key_grant']['key_prefix'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'SDK grant record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'SDK grant record not found.', retryable: false);
        }

        $merged = array_merge($existing['payload'], $payload);
        $validated = $this->validateAndSanitize($merged);
        $newStatus = isset($payload['status']) && $payload['status'] === 'revoked' ? 'revoked' : 'active';
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->buildGrantAndManifest($validated, $principal->tenantId, $degraded, $startedAt);
        $computed['revoked'] = ($newStatus === 'revoked');

        $secret = TenantResilienceGuard::resolveSigningSecret();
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
            status: $newStatus,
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
                'status' => $newStatus,
                'version' => $updated['version'],
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array{deleted: bool, id: string, immutable_quota_consumed: int}
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'SDK grant record not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Validates input and strips any raw plaintext API key, persisting ONLY its SHA-256 hash and safe prefix.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function validateAndSanitize(array $payload): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'INVALID_CONTRACT_VERSION', 'contract_version must be internal.core.v1.', retryable: false);
        }

        $target = strtolower(trim((string) ($payload['sdk_target'] ?? '')));
        if (! in_array($target, self::ALLOWED_TARGETS, true)) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_SDK_TARGET', 'sdk_target must be one of: typescript, php, python, go.', retryable: false);
        }

        $apiVersion = trim((string) ($payload['api_version'] ?? '1.0.0'));
        if (! preg_match('/^1\.\d+\.\d+$/', $apiVersion)) {
            throw new ProdFeatureException(422, 'FROZEN_V1_VERSION_VIOLATION', 'api_version must remain pinned to frozen v1.x.y semver.', retryable: false);
        }

        $keyLabel = trim((string) ($payload['key_label'] ?? ''));
        if ($keyLabel === '' || strlen($keyLabel) > 64) {
            throw new ProdFeatureException(400, 'INVALID_KEY_LABEL', 'key_label must be 1..64 characters.', retryable: false);
        }

        $rawScopes = $payload['scopes'] ?? [];
        if (! is_array($rawScopes) || $rawScopes === []) {
            throw new ProdFeatureException(400, 'INVALID_SCOPES', 'scopes must be a non-empty array.', retryable: false);
        }

        $scopes = [];
        foreach ($rawScopes as $scope) {
            $s = trim((string) $scope);
            if (! in_array($s, self::ALLOWED_SCOPES, true)) {
                throw new ProdFeatureException(400, 'UNKNOWN_SCOPE', "Unsupported scope: {$s}", retryable: false);
            }
            $scopes[] = $s;
        }
        $scopes = array_values(array_unique($scopes));

        $openapiDigest = strtolower(trim((string) ($payload['openapi_digest'] ?? '')));
        if (! preg_match('/^[a-f0-9]{64}$/', $openapiDigest)) {
            throw new ProdFeatureException(422, 'INVALID_OPENAPI_DIGEST', 'openapi_digest must be a 64-char lowercase SHA-256 hex digest.', retryable: false);
        }

        $keySha256 = (string) ($payload['key_sha256'] ?? '');
        $keyPrefix = (string) ($payload['key_prefix'] ?? '');

        if (isset($payload['raw_api_key']) && is_string($payload['raw_api_key']) && $payload['raw_api_key'] !== '') {
            $rawKey = $payload['raw_api_key'];
            if (strlen($rawKey) < 16) {
                throw new ProdFeatureException(422, 'WEAK_API_KEY', 'raw_api_key must be at least 16 characters.', retryable: false);
            }
            $keySha256 = hash('sha256', $rawKey);
            $keyPrefix = substr($rawKey, 0, 8) . '...';
        } elseif (! preg_match('/^[a-f0-9]{64}$/', $keySha256)) {
            throw new ProdFeatureException(400, 'MISSING_API_KEY_MATERIAL', 'Either raw_api_key or pre-hashed key_sha256 is required.', retryable: false);
        }

        if ($keyPrefix === '') {
            $keyPrefix = substr($keySha256, 0, 8) . '...';
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'sdk_target' => $target,
            'api_version' => $apiVersion,
            'key_label' => $keyLabel,
            'scopes' => $scopes,
            'openapi_digest' => $openapiDigest,
            'key_sha256' => $keySha256,
            'key_prefix' => $keyPrefix,
        ];
    }

    /**
     * @param  array<string, mixed>  $validated
     * @return array<string, mixed>
     */
    private function buildGrantAndManifest(array $validated, string $tenantId, bool $degraded, int $startedAt): array
    {
        $elapsedMs = (hrtime(true) - $startedAt) / 1_000_000;
        $packageMap = [
            'typescript' => '@invoise-rj/sdk-v1',
            'php' => 'invoise-rj/sdk-v1',
            'python' => 'invoise-rj-sdk-v1',
            'go' => 'github.com/archivv-nptel/invoise-rj-sdk-go/v1',
        ];

        $target = (string) $validated['sdk_target'];
        $manifestDigest = hash('sha256', json_encode([
            'tenant_id' => $tenantId,
            'target' => $target,
            'api_version' => $validated['api_version'],
            'openapi_digest' => $validated['openapi_digest'],
            'frozen' => true,
        ], JSON_THROW_ON_ERROR));

        return [
            'api_key_grant' => [
                'tenant_id' => $tenantId,
                'key_label' => $validated['key_label'],
                'key_sha256' => $validated['key_sha256'],
                'key_prefix' => $validated['key_prefix'],
                'scopes' => $validated['scopes'],
                'plaintext_stored' => false,
            ],
            'sdk_manifest' => [
                'target' => $target,
                'package' => $packageMap[$target] ?? '@invoise-rj/sdk-v1',
                'api_version' => $validated['api_version'],
                'openapi_digest' => $validated['openapi_digest'],
                'manifest_digest' => $manifestDigest,
                'frozen' => true,
                'protocols' => ['openapi-3.1', 'grpc-proto3'],
            ],
            'sla' => [
                'gateway_auth_budget_ms' => 15,
                'measured_ms' => round($elapsedMs, 3),
                'within_sla' => $elapsedMs < 15.0,
            ],
            'degraded_fallback_used' => $degraded,
            'fallback_mode' => $degraded ? 'cached_frozen_manifest' : 'live_registry',
        ];
    }
}
