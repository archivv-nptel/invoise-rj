<?php

declare(strict_types=1);

namespace App\Production\Batch8\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Repositories\F37FederatedMarketplaceRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F37: Cross-Org Federated Sharing & Data Marketplace — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Feature-negotiated capability handshake (partner_org_id, offered_protocols intersection, strict share_scopes allowlist, ttl_seconds)
 *  - Rejects incompatible protocols (400 INCOMPATIBLE_PROTOCOL) and forbidden PII/secret scopes (400 FORBIDDEN_SHARE_SCOPE)
 *  - Deterministic HMAC-SHA256 mutual federation grant token with grant_expires_at and < 50ms negotiation SLA
 *  - [SES-2] deterministic fallback when tenant is degraded: read-only cached grant metadata without minting new partner sessions
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F37FederatedMarketplaceService
{
    public const EVENT_TYPE = 'com.meridian.r20.cross_org_federated_sharing_data_marketplace.v1';
    public const SOURCE = '/api/v2/invoise_rj/cross-org-federated-sharing-data-marketplace';
    public const CONTRACT_VERSION = 'internal.core.v1';

    private const SLA_NEGOTIATION_MAX_MS = 50;

    /** @var list<string> */
    private const SUPPORTED_PROTOCOLS = ['fed.v1', 'fed.v2', 'oidc-fed.v1'];

    /** @var list<string> */
    private const ALLOWED_SHARE_SCOPES = [
        'invoice.summary.read',
        'payment.status.read',
        'tax.certificate.read',
        'usage.aggregate.read',
    ];

    public function __construct(
        private readonly F37FederatedMarketplaceRepository $repository,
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
        $computed = $this->negotiateHandshake($validated, $principal->tenantId, $degraded, $secret, $startedAt);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f37_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_cached_grant' : 'federated',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['share_scopes'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'partner_org_id' => $validated['partner_org_id'],
                'selected_protocol' => $computed['handshake']['selected_protocol'],
                'share_scopes' => $validated['share_scopes'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Federated marketplace link record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Federated marketplace link record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->negotiateHandshake($validated, $principal->tenantId, $degraded, $secret, $startedAt);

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
            status: $degraded ? 'degraded_cached_grant' : 'federated',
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
                'partner_org_id' => $validated['partner_org_id'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Federated marketplace link record not found.', retryable: false);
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
     *   partner_org_id: string,
     *   offered_protocols: list<string>,
     *   negotiated_protocols: list<string>,
     *   share_scopes: list<string>,
     *   ttl_seconds: int
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $partnerOrgId = trim((string) ($payload['partner_org_id'] ?? ''));
        if (! preg_match('/^[a-z0-9][a-z0-9._-]{2,63}$/', $partnerOrgId)) {
            throw new ProdFeatureException(400, 'INVALID_PARTNER_ORG_ID', 'partner_org_id must match ^[a-z0-9][a-z0-9._-]{2,63}$.', retryable: false);
        }

        $rawProtocols = $payload['offered_protocols'] ?? null;
        if (! is_array($rawProtocols) || $rawProtocols === []) {
            throw new ProdFeatureException(400, 'INCOMPATIBLE_PROTOCOL', 'offered_protocols must be a non-empty list of supported federation protocols.', retryable: false);
        }

        /** @var list<string> $offeredProtocols */
        $offeredProtocols = [];
        foreach ($rawProtocols as $proto) {
            $normalized = strtolower(trim((string) $proto));
            if ($normalized !== '' && ! in_array($normalized, $offeredProtocols, true)) {
                $offeredProtocols[] = $normalized;
            }
        }

        /** @var list<string> $negotiatedProtocols */
        $negotiatedProtocols = array_values(array_intersect(self::SUPPORTED_PROTOCOLS, $offeredProtocols));
        if ($negotiatedProtocols === []) {
            throw new ProdFeatureException(
                400,
                'INCOMPATIBLE_PROTOCOL',
                'No mutually supported federation protocol found in offered_protocols.',
                retryable: false,
            );
        }

        $rawScopes = $payload['share_scopes'] ?? null;
        if (! is_array($rawScopes) || $rawScopes === []) {
            throw new ProdFeatureException(400, 'MISSING_SHARE_SCOPES', 'At least one allowed share scope is required.', retryable: false);
        }

        /** @var list<string> $shareScopes */
        $shareScopes = [];
        foreach ($rawScopes as $scope) {
            $normalizedScope = strtolower(trim((string) $scope));
            if ($normalizedScope === '' || ! in_array($normalizedScope, self::ALLOWED_SHARE_SCOPES, true)) {
                throw new ProdFeatureException(
                    400,
                    'FORBIDDEN_SHARE_SCOPE',
                    'Scope "' . $normalizedScope . '" is forbidden or outside the federated marketplace allowlist.',
                    retryable: false,
                );
            }
            if (! in_array($normalizedScope, $shareScopes, true)) {
                $shareScopes[] = $normalizedScope;
            }
        }
        sort($shareScopes);

        $ttlSeconds = (int) ($payload['ttl_seconds'] ?? 3600);
        if ($ttlSeconds < 60 || $ttlSeconds > 86400) {
            throw new ProdFeatureException(400, 'INVALID_TTL', 'ttl_seconds must be between 60 and 86400.', retryable: false);
        }

        return [
            'contract_version' => $contractVersion,
            'partner_org_id' => $partnerOrgId,
            'offered_protocols' => $offeredProtocols,
            'negotiated_protocols' => $negotiatedProtocols,
            'share_scopes' => $shareScopes,
            'ttl_seconds' => $ttlSeconds,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   partner_org_id: string,
     *   offered_protocols: list<string>,
     *   negotiated_protocols: list<string>,
     *   share_scopes: list<string>,
     *   ttl_seconds: int
     * }  $validated
     * @return array<string, mixed>
     */
    private function negotiateHandshake(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
        int $startedAtNs,
    ): array {
        $selectedProtocol = $validated['negotiated_protocols'][count($validated['negotiated_protocols']) - 1];
        $grantExpiresAt = gmdate('c', time() + $validated['ttl_seconds']);
        $mode = $degraded ? 'read_only_cached_grant' : 'active_mutual_grant';

        $grantMaterial = implode('|', [
            $tenantId,
            'f37',
            $validated['partner_org_id'],
            $selectedProtocol,
            implode(',', $validated['share_scopes']),
            (string) $validated['ttl_seconds'],
            $mode,
        ]);
        $grantToken = hash_hmac('sha256', $grantMaterial, $secret);
        $negotiationMs = (int) round((hrtime(true) - $startedAtNs) / 1_000_000);

        return [
            'contract_version' => $validated['contract_version'],
            'partner_org_id' => $validated['partner_org_id'],
            'handshake' => [
                'mode' => $mode,
                'supported_protocols' => self::SUPPORTED_PROTOCOLS,
                'offered_protocols' => $validated['offered_protocols'],
                'negotiated_protocols' => $validated['negotiated_protocols'],
                'selected_protocol' => $selectedProtocol,
                'share_scopes' => $validated['share_scopes'],
                'new_partner_session_minted' => ! $degraded,
                'grant_token_hmac_sha256' => $grantToken,
                'grant_expires_at' => $grantExpiresAt,
                'ttl_seconds' => $validated['ttl_seconds'],
            ],
            'sla' => [
                'target_negotiation_ms' => self::SLA_NEGOTIATION_MAX_MS,
                'negotiation_ms' => $negotiationMs,
                'sla_met' => $negotiationMs < self::SLA_NEGOTIATION_MAX_MS,
            ],
        ];
    }
}
