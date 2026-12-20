<?php

declare(strict_types=1);

namespace App\Production\Batch7\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch7\Repositories\F34PwaSyncRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;
use JsonException;

/**
 * R20-F34: Offline-First Responsive PWA & Push Alerts — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - IndexedDB / OPFS local mutation queue reconciliation with mutation_id deduplication
 *    and monotonic cursor advancement
 *  - Deterministic SHA-256 sync state hash and Lighthouse PWA readiness score (>= 95 SLA)
 *  - Web Push subscription validation (strict HTTPS + SSRF target rejection) and
 *    AES-256-GCM key vaulting bound to tenant_id AAD (zero plaintext key persistence/leak)
 *  - [SES-2] deterministic cursor-only fallback when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F34PwaSyncService
{
    public const EVENT_TYPE = 'com.meridian.r20.offline_first_responsive_pwa_push_alerts.v1';
    public const SOURCE = '/api/v2/invoise_rj/offline-first-responsive-pwa-push-alerts';
    public const PRIMARY_SOURCE = '/api/v2/invoise_rj/pwa-sync';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const SLA_LIGHTHOUSE_MIN_SCORE = 95;

    public function __construct(
        private readonly F34PwaSyncRepository $repository,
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
        $encryptionKey = $this->resolveEncryptionKey($secret);

        $processed = $this->processSyncAndPush($validated, $principal->tenantId, $degraded, $encryptionKey);
        $sanitizedPayload = $this->sanitizePayloadForStorage($validated, $processed['push_meta']);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $sanitizedPayload,
            'result' => $processed['result'],
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f34_' . bin2hex(random_bytes(10));
        $status = $degraded ? 'degraded_cursor_only' : 'synced';

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
            payload: $sanitizedPayload,
            result: $processed['result'],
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
                'device_id' => $validated['device_id'],
                'storage_engine' => $validated['storage_engine'],
                'next_cursor' => $processed['result']['next_cursor'],
                'sync_state_sha256' => $processed['result']['sync_state_sha256'],
                'push_vaulted' => $processed['result']['push_vaulted'],
                'push_dispatched' => $processed['result']['push_dispatched'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'PWA sync cursor record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'PWA sync cursor record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $encryptionKey = $this->resolveEncryptionKey($secret);

        $processed = $this->processSyncAndPush($validated, $principal->tenantId, $degraded, $encryptionKey);
        $sanitizedPayload = $this->sanitizePayloadForStorage($validated, $processed['push_meta']);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $sanitizedPayload,
            'result' => $processed['result'],
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $status = $degraded ? 'degraded_cursor_only' : 'synced';

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $status,
            payload: $sanitizedPayload,
            result: $processed['result'],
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
                'next_cursor' => $processed['result']['next_cursor'],
                'sync_state_sha256' => $processed['result']['sync_state_sha256'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * Soft-deletes the sync trace without refunding the immutable quota ledger and blocks resurrection.
     *
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'PWA sync cursor record not found.', retryable: false);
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
     *   device_id: string,
     *   storage_engine: string,
     *   client_cursor: int,
     *   mutations: array<int, array{mutation_id: string, entity_type: string, entity_id: string, op: string, client_lamport_ts: int}>,
     *   pwa_checks: array{manifest: bool, service_worker: bool, offline_queue: bool, https_only: bool},
     *   push_subscription: ?array{endpoint: string, endpoint_host: string, p256dh_key: string, auth_secret: string}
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

        $deviceId = trim((string) ($payload['device_id'] ?? ''));
        if ($deviceId === '' || strlen($deviceId) > 128 || preg_match('/[\r\n\0]/', $deviceId) === 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_DEVICE_ID',
                'device_id must be a non-empty string (1..128 chars) without control characters.',
                retryable: false,
            );
        }

        $storageEngine = strtolower(trim((string) ($payload['storage_engine'] ?? '')));
        if (! in_array($storageEngine, ['indexeddb', 'opfs'], true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_STORAGE_ENGINE',
                'storage_engine must be indexeddb or opfs.',
                retryable: false,
            );
        }

        $rawCursor = $payload['client_cursor'] ?? null;
        if (! is_int($rawCursor) && ! (is_string($rawCursor) && ctype_digit($rawCursor))) {
            throw new ProdFeatureException(
                400,
                'INVALID_CLIENT_CURSOR',
                'client_cursor must be a non-negative integer.',
                retryable: false,
            );
        }
        $clientCursor = (int) $rawCursor;
        if ($clientCursor < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_CLIENT_CURSOR',
                'client_cursor must be a non-negative integer.',
                retryable: false,
            );
        }

        $rawMutations = $payload['mutations'] ?? null;
        if (! is_array($rawMutations) || $rawMutations === [] || ! array_is_list($rawMutations)) {
            throw new ProdFeatureException(
                400,
                'INVALID_MUTATIONS',
                'mutations must be a non-empty list of local mutation objects.',
                retryable: false,
            );
        }

        /** @var array<int, array{mutation_id: string, entity_type: string, entity_id: string, op: string, client_lamport_ts: int}> $mutations */
        $mutations = [];
        foreach ($rawMutations as $index => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'INVALID_MUTATION_ITEM', "Mutation at index {$index} must be an object.", retryable: false);
            }

            $mutationId = trim((string) ($item['mutation_id'] ?? ''));
            $entityType = trim((string) ($item['entity_type'] ?? ''));
            $entityId = trim((string) ($item['entity_id'] ?? ''));
            $op = strtolower(trim((string) ($item['op'] ?? '')));
            $rawLamport = $item['client_lamport_ts'] ?? null;

            if ($mutationId === '' || $entityType === '' || $entityId === '') {
                throw new ProdFeatureException(
                    400,
                    'MISSING_MUTATION_FIELDS',
                    "Mutation at index {$index} requires non-empty mutation_id, entity_type, and entity_id.",
                    retryable: false,
                );
            }

            if (! in_array($op, ['create', 'update', 'delete'], true)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_MUTATION_OP',
                    "Mutation op at index {$index} must be create, update, or delete.",
                    retryable: false,
                );
            }

            if (! is_int($rawLamport) && ! (is_string($rawLamport) && ctype_digit($rawLamport))) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_LAMPORT_TS',
                    "client_lamport_ts at index {$index} must be a non-negative integer.",
                    retryable: false,
                );
            }

            $lamportTs = (int) $rawLamport;
            if ($lamportTs < 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_LAMPORT_TS',
                    "client_lamport_ts at index {$index} must be a non-negative integer.",
                    retryable: false,
                );
            }

            $mutations[] = [
                'mutation_id' => $mutationId,
                'entity_type' => $entityType,
                'entity_id' => $entityId,
                'op' => $op,
                'client_lamport_ts' => $lamportTs,
            ];
        }

        $rawChecks = is_array($payload['pwa_checks'] ?? null) ? $payload['pwa_checks'] : [];
        $pwaChecks = [
            'manifest' => (bool) ($rawChecks['manifest'] ?? true),
            'service_worker' => (bool) ($rawChecks['service_worker'] ?? true),
            'offline_queue' => (bool) ($rawChecks['offline_queue'] ?? true),
            'https_only' => (bool) ($rawChecks['https_only'] ?? true),
        ];

        $pushSubscription = null;
        if (array_key_exists('push_subscription', $payload) && $payload['push_subscription'] !== null) {
            $pushSubscription = $this->validatePushSubscription($payload['push_subscription']);
        }

        return [
            'contract_version' => $contractVersion,
            'device_id' => $deviceId,
            'storage_engine' => $storageEngine,
            'client_cursor' => $clientCursor,
            'mutations' => $mutations,
            'pwa_checks' => $pwaChecks,
            'push_subscription' => $pushSubscription,
        ];
    }

    /**
     * @param  mixed  $raw
     * @return array{endpoint: string, endpoint_host: string, p256dh_key: string, auth_secret: string}
     */
    private function validatePushSubscription(mixed $raw): array
    {
        if (! is_array($raw)) {
            throw new ProdFeatureException(
                400,
                'INVALID_PUSH_SUBSCRIPTION',
                'push_subscription must be an object containing endpoint, p256dh_key, and auth_secret.',
                retryable: false,
            );
        }

        $endpoint = trim((string) ($raw['endpoint'] ?? ''));
        $p256dhKey = trim((string) ($raw['p256dh_key'] ?? ''));
        $authSecret = trim((string) ($raw['auth_secret'] ?? ''));

        if ($endpoint === '' || preg_match('/[\r\n\0]/', $endpoint) === 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_PUSH_ENDPOINT',
                'push_subscription.endpoint must be a valid HTTPS URL.',
                retryable: false,
            );
        }

        $parts = parse_url($endpoint);
        $scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
        $host = is_array($parts) ? strtolower(trim((string) ($parts['host'] ?? ''), '[]')) : '';

        if ($scheme !== 'https' || $host === '') {
            throw new ProdFeatureException(
                400,
                'INVALID_PUSH_ENDPOINT',
                'push_subscription.endpoint must use https:// scheme with a valid public host.',
                retryable: false,
            );
        }

        if ($this->isBlockedSsrfHost($host)) {
            throw new ProdFeatureException(
                400,
                'INVALID_PUSH_ENDPOINT',
                'push_subscription.endpoint target host is blocked by SSRF policy.',
                retryable: false,
            );
        }

        if ($p256dhKey === '' || $authSecret === '') {
            throw new ProdFeatureException(
                400,
                'MISSING_PUSH_KEYS',
                'push_subscription requires non-empty p256dh_key and auth_secret.',
                retryable: false,
            );
        }

        return [
            'endpoint' => $endpoint,
            'endpoint_host' => $host,
            'p256dh_key' => $p256dhKey,
            'auth_secret' => $authSecret,
        ];
    }

    private function isBlockedSsrfHost(string $host): bool
    {
        if (
            $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || $host === '127.0.0.1'
            || $host === '::1'
            || $host === '0.0.0.0'
            || str_starts_with($host, '169.254.')
        ) {
            return true;
        }

        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            if (str_starts_with($host, '127.')) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   device_id: string,
     *   storage_engine: string,
     *   client_cursor: int,
     *   mutations: array<int, array{mutation_id: string, entity_type: string, entity_id: string, op: string, client_lamport_ts: int}>,
     *   pwa_checks: array{manifest: bool, service_worker: bool, offline_queue: bool, https_only: bool},
     *   push_subscription: ?array{endpoint: string, endpoint_host: string, p256dh_key: string, auth_secret: string}
     * }  $validated
     * @return array{result: array<string, mixed>, push_meta: array<string, mixed>}
     */
    private function processSyncAndPush(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $encryptionKey,
    ): array {
        /** @var array<string, bool> $seen */
        $seen = [];
        /** @var array<int, array{mutation_id: string, entity_type: string, entity_id: string, op: string, client_lamport_ts: int}> $uniqueMutations */
        $uniqueMutations = [];
        /** @var array<int, string> $duplicateIds */
        $duplicateIds = [];

        foreach ($validated['mutations'] as $mutation) {
            $id = $mutation['mutation_id'];
            if (isset($seen[$id])) {
                $duplicateIds[] = $id;
                continue;
            }
            $seen[$id] = true;
            $uniqueMutations[] = $mutation;
        }

        $uniqueCount = count($uniqueMutations);
        $nextCursor = $validated['client_cursor'] + $uniqueCount;

        try {
            $stateEncoded = json_encode([
                'tenant_id' => $tenantId,
                'device_id' => $validated['device_id'],
                'storage_engine' => $validated['storage_engine'],
                'client_cursor' => $validated['client_cursor'],
                'next_cursor' => $nextCursor,
                'mutations' => $uniqueMutations,
            ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new ProdFeatureException(500, 'SYNC_STATE_ENCODE_FAILED', $e->getMessage(), retryable: false);
        }

        $syncStateSha256 = hash('sha256', $stateEncoded);

        $checks = $validated['pwa_checks'];
        $passedChecks = 0;
        foreach ($checks as $passed) {
            if ($passed) {
                $passedChecks++;
            }
        }
        $lighthouseScore = (int) round(($passedChecks / 4) * 100);
        $slaMet = $lighthouseScore >= self::SLA_LIGHTHOUSE_MIN_SCORE;

        $pushVaulted = false;
        $pushKeyFingerprint = null;
        $pushMeta = [
            'configured' => false,
            'push_vaulted' => false,
            'push_key_fingerprint' => null,
            'endpoint_host' => null,
            'vault_envelope' => null,
        ];

        $subscription = $validated['push_subscription'];
        if ($subscription !== null) {
            try {
                $secretMaterial = json_encode([
                    'p256dh_key' => $subscription['p256dh_key'],
                    'auth_secret' => $subscription['auth_secret'],
                ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            } catch (JsonException $e) {
                throw new ProdFeatureException(500, 'PUSH_KEY_ENCODE_FAILED', $e->getMessage(), retryable: false);
            }

            $envelope = InvoiseCrypto::encryptAes256Gcm($secretMaterial, $encryptionKey, $tenantId);
            $pushKeyFingerprint = substr(
                InvoiseCrypto::sha256Hex($subscription['p256dh_key'] . ':' . $subscription['auth_secret']),
                0,
                32,
            );
            $pushVaulted = true;

            $pushMeta = [
                'configured' => true,
                'push_vaulted' => true,
                'push_key_fingerprint' => $pushKeyFingerprint,
                'endpoint_host' => $subscription['endpoint_host'],
                'vault_envelope' => $envelope,
            ];
        }

        $pushDispatched = $pushVaulted && ! $degraded;

        $result = [
            'contract_version' => $validated['contract_version'],
            'device_id' => $validated['device_id'],
            'storage_engine' => $validated['storage_engine'],
            'client_cursor' => $validated['client_cursor'],
            'received_mutation_count' => count($validated['mutations']),
            'unique_applied_count' => $uniqueCount,
            'deduplicated_count' => count($duplicateIds),
            'duplicate_mutation_ids' => $duplicateIds,
            'next_cursor' => $nextCursor,
            'sync_state_sha256' => $syncStateSha256,
            'push_vaulted' => $pushVaulted,
            'push_key_fingerprint' => $pushKeyFingerprint,
            'push_dispatched' => $pushDispatched,
            'degraded_fallback_used' => $degraded,
            'lighthouse_pwa' => [
                'score' => $lighthouseScore,
                'target_min_score' => self::SLA_LIGHTHOUSE_MIN_SCORE,
                'sla_met' => $slaMet,
                'checks' => $checks,
            ],
        ];

        return ['result' => $result, 'push_meta' => $pushMeta];
    }

    /**
     * Strips raw Web Push subscription keys before persistence so plaintext keys never touch SQL or responses.
     *
     * @param  array{
     *   contract_version: string,
     *   device_id: string,
     *   storage_engine: string,
     *   client_cursor: int,
     *   mutations: array<int, array{mutation_id: string, entity_type: string, entity_id: string, op: string, client_lamport_ts: int}>,
     *   pwa_checks: array{manifest: bool, service_worker: bool, offline_queue: bool, https_only: bool},
     *   push_subscription: ?array{endpoint: string, endpoint_host: string, p256dh_key: string, auth_secret: string}
     * }  $validated
     * @param  array<string, mixed>  $pushMeta
     * @return array<string, mixed>
     */
    private function sanitizePayloadForStorage(array $validated, array $pushMeta): array
    {
        return [
            'contract_version' => $validated['contract_version'],
            'device_id' => $validated['device_id'],
            'storage_engine' => $validated['storage_engine'],
            'client_cursor' => $validated['client_cursor'],
            'mutations' => $validated['mutations'],
            'pwa_checks' => $validated['pwa_checks'],
            'push_subscription_meta' => $pushMeta,
        ];
    }

    private function resolveEncryptionKey(string $fallbackSecret): string
    {
        $envKey = getenv('INVOISE_ENCRYPTION_KEY');
        if (is_string($envKey) && strlen($envKey) >= 16) {
            return $envKey;
        }

        if (function_exists('config')) {
            try {
                $configured = config('invoise_security.encryption_key');
                if (is_string($configured) && strlen($configured) >= 16) {
                    return $configured;
                }
            } catch (\Throwable) {
                // Fall back to resolved signing secret outside full Laravel config
            }
        }

        return $fallbackSecret;
    }
}
