<?php

declare(strict_types=1);

namespace Sdk\V1;

use App\Repositories\ApiKeyGrantF16Repository;
use DateTimeImmutable;
use DateTimeZone;
use JsonException;

final class FrozenV10OpenapiGrpcTypedClientSdksService
{
    public const DEGRADED_SLA_MS = 500.0;

    private FrozenV10OpenapiGrpcTypedClientSdksSchema $schema;

    private FrozenV10OpenapiGrpcTypedClientSdksAdapter $adapter;

    private ApiKeyGrantManager $grantManager;

    private FrozenContractCompatibilityChecker $compatibilityChecker;

    private ?ApiKeyGrantF16Repository $repository;

    /** @var array<string, array<string, mixed>> */
    private array $memoryStore = [];

    public function __construct(
        FrozenV10OpenapiGrpcTypedClientSdksSchema $schema,
        FrozenV10OpenapiGrpcTypedClientSdksAdapter $adapter,
        ApiKeyGrantManager $grantManager,
        FrozenContractCompatibilityChecker $compatibilityChecker,
        ?ApiKeyGrantF16Repository $repository = null
    ) {
        $this->schema = $schema;
        $this->adapter = $adapter;
        $this->grantManager = $grantManager;
        $this->compatibilityChecker = $compatibilityChecker;
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => $this->adapter->isCircuitOpen() ? 'degraded' : 'ok',
            'service' => 'frozen-v1-0-openapi-grpc-typed-client-sdks',
            'feature_id' => FrozenV10OpenapiGrpcTypedClientSdksSchema::FEATURE_ID,
            'frozen_version' => FrozenContractCompatibilityChecker::FROZEN_VERSION,
            'contract' => $this->schema->metadata(),
            'adapter' => $this->adapter->status(),
            'sdk_manifest' => $this->compatibilityChecker->buildTypedSdkManifest(),
            'sla' => [
                'auth_validation_ms' => ApiKeyGrantManager::AUTH_VALIDATION_SLA_MS,
                'degraded_fallback_ms' => self::DEGRADED_SLA_MS,
            ],
            'timestamp' => (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z'),
        ];
    }

    /**
     * @param list<string> $scopes
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function issueGrant(
        ?string $tenantIdHeader,
        array $scopes,
        ?string $idempotencyKeyHeader,
        array $input
    ): array {
        $startedAt = hrtime(true);

        $tenantId = TenantAuthorizer::validateTenantId($tenantIdHeader);
        TenantAuthorizer::assertScope($scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $idempotencyKey = $this->schema->validateIdempotencyKey($idempotencyKeyHeader);
        $validated = $this->schema->validateIssueGrantInput($input);

        if ($validated['registry_url'] !== null) {
            $this->adapter->assertSafeTargetUrl($validated['registry_url']);
        }

        $normalizedGrantScopes = $this->grantManager->normalizeAndValidateScopes($validated['scopes']);
        $sdkManifest = $this->compatibilityChecker->buildTypedSdkManifest($validated['sdk_languages']);

        $compatibilityReport = null;
        if ($validated['candidate_contract'] !== null) {
            $compatibilityReport = $this->compatibilityChecker->verifyCompatibility($validated['candidate_contract']);
            if (! $compatibilityReport['compatible']) {
                throw DomainException::validation(
                    'Frozen v1.0 contract breaking changes detected.',
                    [
                        'frozen_version' => $compatibilityReport['frozen_version'],
                        'breaking_changes' => $compatibilityReport['breaking_changes'],
                    ],
                    'FROZEN_CONTRACT_BREAKING_CHANGE'
                );
            }
        } else {
            $compatibilityReport = $this->compatibilityChecker->verifyCompatibility(
                $this->compatibilityChecker->frozenV1Baseline()
            );
        }

        $requestFingerprint = ChecksumChain::payloadHash([
            'client_name' => $validated['client_name'],
            'scopes' => $normalizedGrantScopes,
            'ttl_seconds' => $validated['ttl_seconds'],
            'sdk_languages' => $validated['sdk_languages'],
            'registry_url' => $validated['registry_url'],
            'candidate_fingerprint' => $compatibilityReport['candidate_fingerprint'],
        ]);

        $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        if ($existing !== null) {
            $existingPayload = $this->decodePayload((string) $existing['payload_json']);
            $existingFingerprint = isset($existingPayload['request_fingerprint']) && is_string($existingPayload['request_fingerprint'])
                ? $existingPayload['request_fingerprint']
                : '';

            if (! hash_equals($existingFingerprint, $requestFingerprint)) {
                throw DomainException::conflict('Idempotency-Key already used with a different grant payload.', [
                    'idempotency_key' => $idempotencyKey,
                    'existing_grant_id' => $existing['id'],
                ], 'IDEMPOTENCY_PAYLOAD_CONFLICT');
            }

            $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

            return [
                'http_status' => 200,
                'replayed' => true,
                'degraded' => isset($existingPayload['degraded']) && $existingPayload['degraded'] === true,
                'auth_validation_ms' => $elapsedMs,
                'sla_met' => $elapsedMs < ApiKeyGrantManager::AUTH_VALIDATION_SLA_MS,
                'grant' => $this->formatPublicRecord($existing, $existingPayload),
            ];
        }

        $grantId = 'grant_' . bin2hex(random_bytes(12));
        $issued = $this->grantManager->issueGrant(
            grantId: $grantId,
            tenantId: $tenantId,
            clientName: $validated['client_name'],
            scopes: $normalizedGrantScopes,
            ttlSeconds: $validated['ttl_seconds']
        );

        $cloudEvent = $this->schema->buildCloudEvent(
            eventId: 'evt_' . bin2hex(random_bytes(10)),
            tenantId: $tenantId,
            subject: 'grant/' . $grantId,
            data: [
                'grant_id' => $grantId,
                'client_name' => $validated['client_name'],
                'key_prefix' => $issued['key_prefix'],
                'scopes' => $issued['scopes'],
                'expires_at' => $issued['expires_at'],
                'frozen_version' => FrozenContractCompatibilityChecker::FROZEN_VERSION,
                'contract_fingerprint' => $sdkManifest['contract_fingerprint'],
            ],
            idempotencyKey: $idempotencyKey
        );

        $isDegraded = $validated['force_degraded'] || $this->adapter->isCircuitOpen();
        if ($isDegraded) {
            $dispatchResult = [
                'published' => false,
                'mode' => 'degraded_fallback',
                'fallback_mode' => 'local_frozen_manifest_cache',
                'reason' => 'SDK contract registry unavailable or circuit breaker open; serving frozen v1.0 manifest from deterministic local cache.',
                'circuit_state' => $this->adapter->getCircuitState(),
            ];
        } else {
            $dispatchResult = $this->adapter->publishGrantEvent($cloudEvent, $validated['registry_url']);
        }

        $previousChecksum = $this->getLatestAuditChecksum($tenantId);
        $storedPayload = [
            'grant_id' => $grantId,
            'client_name' => $validated['client_name'],
            'key_prefix' => $issued['key_prefix'],
            'api_key_hash' => $issued['api_key_hash'],
            'hash_algorithm' => $issued['hash_algorithm'],
            'scopes' => $issued['scopes'],
            'issued_at' => $issued['issued_at'],
            'expires_at' => $issued['expires_at'],
            'ttl_seconds' => $issued['ttl_seconds'],
            'request_fingerprint' => $requestFingerprint,
            'previous_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
            'sdk_manifest' => $sdkManifest,
            'compatibility' => $compatibilityReport,
            'cloudevent' => $cloudEvent,
            'registry_dispatch' => $dispatchResult,
            'degraded' => $isDegraded,
        ];

        $auditChecksum = ChecksumChain::compute($previousChecksum, $tenantId, $grantId, $storedPayload);

        $stored = $this->createRecord([
            'id' => $grantId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => $issued['status'],
            'payload_json' => $this->encodePayload($storedPayload),
            'audit_checksum' => $auditChecksum,
        ]);

        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);
        $publicGrant = $this->formatPublicRecord($stored, $storedPayload);
        // Plaintext API key is returned once on initial 201 creation and never persisted.
        $publicGrant['plain_api_key'] = $issued['plain_api_key'];

        return [
            'http_status' => 201,
            'replayed' => false,
            'degraded' => $isDegraded,
            'fallback_mode' => $isDegraded ? 'local_frozen_manifest_cache' : null,
            'auth_validation_ms' => $elapsedMs,
            'sla_met' => $elapsedMs < ApiKeyGrantManager::AUTH_VALIDATION_SLA_MS,
            'degraded_sla_met' => $elapsedMs < self::DEGRADED_SLA_MS,
            'grant' => $publicGrant,
        ];
    }

    /**
     * @param list<string> $scopes
     * @param array<string, mixed> $candidateContract
     * @return array<string, mixed>
     */
    public function verifyCompatibility(
        ?string $tenantIdHeader,
        array $scopes,
        array $candidateContract
    ): array {
        $startedAt = hrtime(true);

        $tenantId = TenantAuthorizer::validateTenantId($tenantIdHeader);
        TenantAuthorizer::assertScope($scopes, TenantAuthorizer::SCOPE_READ);

        $report = $this->compatibilityChecker->verifyCompatibility($candidateContract);
        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'http_status' => 200,
            'tenant_id' => $tenantId,
            'contract_id' => FrozenV10OpenapiGrpcTypedClientSdksSchema::CONTRACT_ID,
            'contract_schema' => FrozenV10OpenapiGrpcTypedClientSdksSchema::CONTRACT_SCHEMA,
            'latency_ms' => $elapsedMs,
            'compatibility' => $report,
        ];
    }

    /**
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function getById(?string $tenantIdHeader, array $scopes, string $id): array
    {
        $tenantId = TenantAuthorizer::validateTenantId($tenantIdHeader);
        TenantAuthorizer::assertScope($scopes, TenantAuthorizer::SCOPE_READ);

        $record = $this->findById($id);
        if ($record === null) {
            throw DomainException::notFound('API key grant record not found.', [
                'id' => $id,
            ], 'GRANT_NOT_FOUND');
        }

        TenantAuthorizer::assertTenantOwnership($tenantId, (string) $record['tenant_id']);

        $payload = $this->decodePayload((string) $record['payload_json']);

        return [
            'http_status' => 200,
            'grant' => $this->formatPublicRecord($record, $payload),
        ];
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function formatPublicRecord(array $record, array $payload): array
    {
        $cloudEvent = isset($payload['cloudevent']) && is_array($payload['cloudevent']) ? $payload['cloudevent'] : [];
        $sdkManifest = isset($payload['sdk_manifest']) && is_array($payload['sdk_manifest']) ? $payload['sdk_manifest'] : [];
        $compatibility = isset($payload['compatibility']) && is_array($payload['compatibility']) ? $payload['compatibility'] : [];
        $dispatch = isset($payload['registry_dispatch']) && is_array($payload['registry_dispatch']) ? $payload['registry_dispatch'] : [];

        return [
            'id' => (string) $record['id'],
            'tenant_id' => (string) $record['tenant_id'],
            'idempotency_key' => (string) $record['idempotency_key'],
            'status' => (string) $record['status'],
            'client_name' => isset($payload['client_name']) && is_string($payload['client_name']) ? $payload['client_name'] : '',
            'key_prefix' => isset($payload['key_prefix']) && is_string($payload['key_prefix']) ? $payload['key_prefix'] : '',
            'api_key_hash' => isset($payload['api_key_hash']) && is_string($payload['api_key_hash']) ? $payload['api_key_hash'] : '',
            'hash_algorithm' => isset($payload['hash_algorithm']) && is_string($payload['hash_algorithm']) ? $payload['hash_algorithm'] : 'HMAC-SHA256',
            'scopes' => isset($payload['scopes']) && is_array($payload['scopes']) ? $payload['scopes'] : [],
            'issued_at' => isset($payload['issued_at']) && is_string($payload['issued_at']) ? $payload['issued_at'] : '',
            'expires_at' => isset($payload['expires_at']) && is_string($payload['expires_at']) ? $payload['expires_at'] : '',
            'audit_checksum' => (string) $record['audit_checksum'],
            'previous_checksum' => isset($payload['previous_checksum']) && is_string($payload['previous_checksum'])
                ? $payload['previous_checksum']
                : ChecksumChain::GENESIS_HASH,
            'sdk_manifest' => $sdkManifest,
            'compatibility' => $compatibility,
            'cloudevent' => $cloudEvent,
            'registry_dispatch' => $dispatch,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        }

        foreach ($this->memoryStore as $record) {
            if ($record['tenant_id'] === $tenantId && $record['idempotency_key'] === $idempotencyKey) {
                return $record;
            }
        }

        return null;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findById(string $id): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findById($id);
        }

        return $this->memoryStore[$id] ?? null;
    }

    private function getLatestAuditChecksum(string $tenantId): ?string
    {
        if ($this->repository !== null) {
            return $this->repository->latestAuditChecksumForTenant($tenantId);
        }

        $latest = null;
        foreach ($this->memoryStore as $record) {
            if ($record['tenant_id'] === $tenantId && is_string($record['audit_checksum'])) {
                $latest = $record['audit_checksum'];
            }
        }

        return $latest;
    }

    /**
     * @param array<string, mixed> $attributes
     * @return array<string, mixed>
     */
    private function createRecord(array $attributes): array
    {
        if ($this->repository !== null) {
            return $this->repository->create($attributes);
        }

        $id = (string) $attributes['id'];
        $this->memoryStore[$id] = $attributes;

        return $attributes;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function encodePayload(array $payload): string
    {
        try {
            return json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw DomainException::validation('Failed to encode API key grant payload JSON.', [
                'reason' => $exception->getMessage(),
            ]);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function decodePayload(string $payloadJson): array
    {
        try {
            $decoded = json_decode($payloadJson, true, 512, JSON_THROW_ON_ERROR);

            return is_array($decoded) ? $decoded : [];
        } catch (JsonException) {
            return [];
        }
    }
}
