<?php

declare(strict_types=1);

namespace Core\Accounting;

use App\Repositories\AccountingSyncStateRepository;
use JsonException;

final class AccountingSyncXeroQuickbooksTallyService
{
    private readonly TenantAuthorizer $authorizer;

    private readonly IsolateScheduler $scheduler;

    private readonly AbiLensRegistry $lensRegistry;

    private readonly AccountingSyncXeroQuickbooksTallyAdapter $adapter;

    private readonly ?AccountingSyncStateRepository $repository;

    /** @var array<string, array<string, mixed>> */
    private array $memoryStore = [];

    /** @var array<string, string> */
    private array $memoryIdempotencyIndex = [];

    public function __construct(
        TenantAuthorizer $authorizer,
        IsolateScheduler $scheduler,
        AbiLensRegistry $lensRegistry,
        AccountingSyncXeroQuickbooksTallyAdapter $adapter,
        ?AccountingSyncStateRepository $repository = null
    ) {
        $this->authorizer = $authorizer;
        $this->scheduler = $scheduler;
        $this->lensRegistry = $lensRegistry;
        $this->adapter = $adapter;
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => 'ok',
            'feature' => AccountingSyncXeroQuickbooksTallySchema::FEATURE_CODE,
            'service' => 'accounting-sync-xero-quickbooks-tally',
            'standalone_mode' => $this->adapter->isStandalone(),
            'supported_providers' => $this->lensRegistry->supportedProviders(),
            'abi_lenses' => $this->lensRegistry->lensVersions(),
            'isolate_pool' => $this->scheduler->poolStats(),
            'circuit_breaker' => $this->adapter->circuitState(),
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * Execute an idempotent accounting sync inside a capability-restricted isolate with SHA-256 audit chaining.
     *
     * @param list<string> $scopes
     * @param array<string, mixed> $payload
     *
     * @return array{http_status: int, replayed: bool, data: array<string, mixed>}
     */
    public function execute(
        ?string $tenantId,
        array $scopes,
        ?string $idempotencyKey,
        array $payload,
        ?string $correlationId = null
    ): array {
        $startNs = hrtime(true);
        $validatedTenantId = $this->authorizer->validateTenantId($tenantId);
        $this->authorizer->assertScope($scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $validatedIdempotencyKey = $this->authorizer->assertIdempotencyKey($idempotencyKey);

        $normalizedPayload = AccountingSyncXeroQuickbooksTallySchema::validateExecutePayload($payload);
        $requestFingerprint = ChecksumChain::fingerprint($normalizedPayload);

        $existing = $this->findByTenantAndIdempotencyKey($validatedTenantId, $validatedIdempotencyKey);
        if ($existing !== null) {
            $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
            $existingFingerprint = (string) ($existingPayload['request_fingerprint'] ?? '');
            if ($existingFingerprint !== '' && !hash_equals($existingFingerprint, $requestFingerprint)) {
                throw DomainException::conflict(
                    'IDEMPOTENCY_CONFLICT',
                    'Idempotency-Key was already used with a different request payload.',
                    ['idempotency_key' => $validatedIdempotencyKey]
                );
            }

            return [
                'http_status' => 200,
                'replayed' => true,
                'data' => $existing,
            ];
        }

        $safeCorrelationId = $this->adapter->sanitizeCorrelationId(
            $correlationId ?? (isset($normalizedPayload['correlation_id']) && is_string($normalizedPayload['correlation_id']) ? $normalizedPayload['correlation_id'] : null)
        );
        $provider = (string) $normalizedPayload['provider'];
        $lensVersion = (string) $normalizedPayload['lens_version'];
        $stateId = 'r20f08_' . bin2hex(random_bytes(12));

        $isolate = $this->scheduler->acquire($validatedTenantId, $provider);
        $lifecycle = $this->scheduler->runLifecycle(
            $isolate,
            $normalizedPayload,
            fn (array $doc): array => $this->lensRegistry->transform($provider, $doc, $lensVersion),
            fn (array $doc): array => array_merge($doc, ['correlation_id' => $safeCorrelationId]),
            fn (array $mapped): array => array_merge($mapped, [
                'reconciled' => true,
                'reconciled_at' => gmdate('Y-m-d\TH:i:s\Z'),
            ])
        );

        $status = AccountingSyncXeroQuickbooksTallySchema::STATE_SYNCED;
        $dispatchReceipt = null;
        $fallbackDetails = null;

        if (($lifecycle['ok'] ?? false) !== true) {
            $status = AccountingSyncXeroQuickbooksTallySchema::STATE_DEGRADED_FALLBACK;
            $fallbackDetails = $this->buildDegradedFallback(
                $stateId,
                $provider,
                (string) ($lifecycle['fault_code'] ?? 'ISOLATE_FAULT_CONTAINED'),
                (string) ($lifecycle['fault_message'] ?? 'Isolate execution fault contained.'),
                $startNs
            );
        } else {
            /** @var array<string, mixed> $isolateOutput */
            $isolateOutput = is_array($lifecycle['output'] ?? null) ? $lifecycle['output'] : [];
            /** @var array<string, mixed> $mappedPayload */
            $mappedPayload = is_array($isolateOutput['mapped_payload'] ?? null) ? $isolateOutput['mapped_payload'] : [];

            try {
                $dispatchReceipt = $this->adapter->dispatch(
                    $provider,
                    $mappedPayload,
                    $safeCorrelationId,
                    [
                        'simulate_sidecar_failure' => (bool) ($normalizedPayload['simulate_sidecar_failure'] ?? false),
                    ]
                );
            } catch (DomainException $e) {
                $status = AccountingSyncXeroQuickbooksTallySchema::STATE_DEGRADED_FALLBACK;
                $fallbackDetails = $this->buildDegradedFallback(
                    $stateId,
                    $provider,
                    $e->errorCode(),
                    $e->getMessage(),
                    $startNs
                );
            }
        }

        $totalDurationMs = round((hrtime(true) - $startNs) / 1_000_000, 4);

        $statePayload = [
            'feature' => AccountingSyncXeroQuickbooksTallySchema::FEATURE_CODE,
            'provider' => $provider,
            'lens_version' => $lensVersion,
            'invoice_number' => $normalizedPayload['invoice_number'],
            'currency' => $normalizedPayload['currency'],
            'correlation_id' => $safeCorrelationId,
            'request_fingerprint' => $requestFingerprint,
            'isolate' => [
                'isolate_id' => $lifecycle['isolate_id'],
                'runtime' => $lifecycle['runtime'],
                'cold_start_ms' => $lifecycle['cold_start_ms'],
                'cpu_ms' => $lifecycle['cpu_ms'],
                'memory_bytes' => $lifecycle['memory_bytes'],
                'hooks_executed' => $lifecycle['hooks_executed'],
                'host_process_intact' => $lifecycle['host_process_intact'],
                'contained' => $lifecycle['contained'],
                'fault_code' => $lifecycle['fault_code'],
            ],
            'lens_output' => $lifecycle['output'],
            'dispatch' => $dispatchReceipt,
            'degraded_fallback' => $fallbackDetails,
            'duration_ms' => $totalDurationMs,
            'history' => [
                [
                    'from' => null,
                    'to' => $status,
                    'reason' => $status === AccountingSyncXeroQuickbooksTallySchema::STATE_DEGRADED_FALLBACK
                        ? 'Deterministic SES-2 degraded fallback activated.'
                        : 'Initial isolate execution and accounting sync completed.',
                    'previous_checksum' => ChecksumChain::GENESIS_HASH,
                    'occurred_at' => gmdate('Y-m-d\TH:i:s\Z'),
                ],
            ],
        ];

        $auditChecksum = ChecksumChain::compute(
            ChecksumChain::GENESIS_HASH,
            $validatedTenantId,
            $stateId,
            $status,
            $statePayload
        );

        $cloudEvent = AccountingSyncXeroQuickbooksTallySchema::buildCloudEvent(
            'evt_' . bin2hex(random_bytes(8)),
            $stateId,
            $validatedTenantId,
            [
                'state_id' => $stateId,
                'status' => $status,
                'provider' => $provider,
                'lens_version' => $lensVersion,
                'audit_checksum' => $auditChecksum,
                'correlation_id' => $safeCorrelationId,
            ]
        );

        $statePayload['cloud_event'] = $cloudEvent;

        $saved = $this->createRecord([
            'id' => $stateId,
            'tenant_id' => $validatedTenantId,
            'idempotency_key' => $validatedIdempotencyKey,
            'status' => $status,
            'payload_json' => $this->encodePayload($statePayload),
            'audit_checksum' => $auditChecksum,
        ]);

        return [
            'http_status' => 201,
            'replayed' => false,
            'data' => $saved,
        ];
    }

    /**
     * @param list<string> $scopes
     *
     * @return array<string, mixed>
     */
    public function getById(?string $tenantId, array $scopes, string $id): array
    {
        $validatedTenantId = $this->authorizer->validateTenantId($tenantId);
        $this->authorizer->assertScope($scopes, TenantAuthorizer::SCOPE_READ);

        $record = $this->findById($id);
        if ($record === null) {
            throw DomainException::notFound(
                'STATE_NOT_FOUND',
                sprintf('Accounting sync state "%s" was not found.', $id),
                ['id' => $id]
            );
        }

        $this->authorizer->assertTenantOwnership($validatedTenantId, (string) $record['tenant_id']);

        return $record;
    }

    /**
     * @param list<string> $scopes
     *
     * @return array<string, mixed>
     */
    public function streamProgress(?string $tenantId, array $scopes, string $id): array
    {
        $record = $this->getById($tenantId, $scopes, $id);
        $status = (string) $record['status'];
        $progress = AccountingSyncXeroQuickbooksTallySchema::progressForState($status);

        $frames = [
            [
                'stage' => AccountingSyncXeroQuickbooksTallySchema::STATE_RECEIVED,
                'progress_percent' => 15,
                'message' => 'Canonical accounting payload validated and accepted.',
            ],
            [
                'stage' => AccountingSyncXeroQuickbooksTallySchema::STATE_ISOLATE_READY,
                'progress_percent' => 40,
                'message' => 'Capability-restricted isolate acquired within cold-start budget.',
            ],
            [
                'stage' => AccountingSyncXeroQuickbooksTallySchema::STATE_SYNCING,
                'progress_percent' => 75,
                'message' => 'ABI lens transformation and sidecar boundary dispatch evaluated.',
            ],
            [
                'stage' => $status,
                'progress_percent' => $progress,
                'message' => sprintf('Sync reached state %s.', $status),
            ],
        ];

        return [
            'id' => $record['id'],
            'tenant_id' => $record['tenant_id'],
            'status' => $status,
            'progress_percent' => $progress,
            'completed' => $progress === 100,
            'audit_checksum' => $record['audit_checksum'],
            'events' => $frames,
        ];
    }

    /**
     * @param list<string> $scopes
     * @param array<string, mixed> $metadata
     *
     * @return array<string, mixed>
     */
    public function transition(
        ?string $tenantId,
        array $scopes,
        string $id,
        string $targetStatus,
        ?string $reason = null,
        array $metadata = []
    ): array {
        $validatedTenantId = $this->authorizer->validateTenantId($tenantId);
        $this->authorizer->assertScope($scopes, TenantAuthorizer::SCOPE_EXECUTE);

        $record = $this->findById($id);
        if ($record === null) {
            throw DomainException::notFound(
                'STATE_NOT_FOUND',
                sprintf('Accounting sync state "%s" was not found.', $id),
                ['id' => $id]
            );
        }

        $this->authorizer->assertTenantOwnership($validatedTenantId, (string) $record['tenant_id']);

        $currentStatus = (string) $record['status'];
        $normalizedTarget = strtoupper(trim($targetStatus));
        AccountingSyncXeroQuickbooksTallySchema::assertValidTransition($currentStatus, $normalizedTarget);

        $previousChecksum = (string) $record['audit_checksum'];
        /** @var array<string, mixed> $payload */
        $payload = is_array($record['payload'] ?? null) ? $record['payload'] : [];
        unset($payload['cloud_event']);

        $history = is_array($payload['history'] ?? null) ? $payload['history'] : [];
        $history[] = [
            'from' => $currentStatus,
            'to' => $normalizedTarget,
            'reason' => $reason ?? sprintf('Transitioned from %s to %s.', $currentStatus, $normalizedTarget),
            'metadata' => $metadata,
            'previous_checksum' => $previousChecksum,
            'occurred_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
        $payload['history'] = $history;

        $nextChecksum = ChecksumChain::compute(
            $previousChecksum,
            $validatedTenantId,
            $id,
            $normalizedTarget,
            $payload
        );

        $payload['cloud_event'] = AccountingSyncXeroQuickbooksTallySchema::buildCloudEvent(
            'evt_' . bin2hex(random_bytes(8)),
            $id,
            $validatedTenantId,
            [
                'state_id' => $id,
                'from_status' => $currentStatus,
                'status' => $normalizedTarget,
                'previous_checksum' => $previousChecksum,
                'audit_checksum' => $nextChecksum,
            ]
        );

        $updated = $this->updateRecord(
            $id,
            $normalizedTarget,
            $this->encodePayload($payload),
            $nextChecksum
        );
        $updated['previous_checksum'] = $previousChecksum;

        return $updated;
    }

    /**
     * @return array<string, mixed>
     */
    private function buildDegradedFallback(
        string $stateId,
        string $provider,
        string $reasonCode,
        string $reasonMessage,
        int $startNs
    ): array {
        $elapsedMs = round((hrtime(true) - $startNs) / 1_000_000, 4);

        return [
            'activated' => true,
            'policy' => 'SES-2',
            'reason_code' => $reasonCode,
            'reason_message' => $reasonMessage,
            'provider' => $provider,
            'replay_token' => 'ses2_' . substr(hash('sha256', $stateId . ':' . $provider), 0, 16),
            'fallback_latency_ms' => $elapsedMs,
            'within_sla_500ms' => $elapsedMs < 500.0,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function encodePayload(array $payload): string
    {
        try {
            return json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new DomainException(
                'PAYLOAD_SERIALIZATION_FAILED',
                'Unable to encode accounting sync state payload.',
                500,
                [],
                $e
            );
        }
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

    /**
     * @return array<string, mixed>|null
     */
    private function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        }

        $composite = $tenantId . '|' . $idempotencyKey;
        $id = $this->memoryIdempotencyIndex[$composite] ?? null;

        return $id !== null ? ($this->memoryStore[$id] ?? null) : null;
    }

    /**
     * @param array{
     *     id: string,
     *     tenant_id: string,
     *     idempotency_key: string,
     *     status: string,
     *     payload_json: string,
     *     audit_checksum: string
     * } $attributes
     *
     * @return array<string, mixed>
     */
    private function createRecord(array $attributes): array
    {
        if ($this->repository !== null) {
            return $this->repository->create($attributes);
        }

        $decoded = json_decode($attributes['payload_json'], true);
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $record = array_merge($attributes, [
            'payload' => is_array($decoded) ? $decoded : [],
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        $this->memoryStore[$attributes['id']] = $record;
        $this->memoryIdempotencyIndex[$attributes['tenant_id'] . '|' . $attributes['idempotency_key']] = $attributes['id'];

        return $record;
    }

    /**
     * @return array<string, mixed>
     */
    private function updateRecord(string $id, string $status, string $payloadJson, string $auditChecksum): array
    {
        if ($this->repository !== null) {
            return $this->repository->updateState($id, $status, $payloadJson, $auditChecksum);
        }

        $existing = $this->memoryStore[$id] ?? [];
        $decoded = json_decode($payloadJson, true);
        $updated = array_merge($existing, [
            'status' => $status,
            'payload_json' => $payloadJson,
            'payload' => is_array($decoded) ? $decoded : [],
            'audit_checksum' => $auditChecksum,
            'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
        $this->memoryStore[$id] = $updated;

        return $updated;
    }
}
