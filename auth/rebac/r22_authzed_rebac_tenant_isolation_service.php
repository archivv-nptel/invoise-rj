<?php

declare(strict_types=1);

namespace Auth\Rebac;

final class R22AuthzedRebacTenantIsolationService
{
    private R22AuthzedRebacTenantIsolationAdapter $adapter;

    private RebacTupleEvaluator $evaluator;

    private AdaptiveTokenBucket $rateLimiter;

    private TransactionalOutbox $outbox;

    /** @var (callable(string, string): ?array<string, mixed>)|null */
    private $findByIdempotency;

    /** @var (callable(string): ?array<string, mixed>)|null */
    private $findById;

    /** @var (callable(array<string, mixed>): void)|null */
    private $saveRecord;

    /** @var (callable(string): ?string)|null */
    private $latestChecksum;

    /** @var (callable(string, string, array<string, mixed>): void)|null */
    private $updateRecordStatus;

    /** @var array<string, array<string, mixed>> */
    private array $memoryRecordsById = [];

    /** @var array<string, string> */
    private array $memoryIdempotencyIndex = [];

    /** @var array<string, string> */
    private array $memoryLatestChecksumByTenant = [];

    private int $totalRequests = 0;

    private int $successfulRequests = 0;

    private int $degradedRequests = 0;

    /**
     * @param (callable(string, string): ?array<string, mixed>)|null $findByIdempotency
     * @param (callable(string): ?array<string, mixed>)|null $findById
     * @param (callable(array<string, mixed>): void)|null $saveRecord
     * @param (callable(string): ?string)|null $latestChecksum
     * @param (callable(string, string, array<string, mixed>): void)|null $updateRecordStatus
     */
    public function __construct(
        R22AuthzedRebacTenantIsolationAdapter $adapter,
        RebacTupleEvaluator $evaluator,
        AdaptiveTokenBucket $rateLimiter,
        TransactionalOutbox $outbox,
        ?callable $findByIdempotency = null,
        ?callable $findById = null,
        ?callable $saveRecord = null,
        ?callable $latestChecksum = null,
        ?callable $updateRecordStatus = null,
    ) {
        $this->adapter = $adapter;
        $this->evaluator = $evaluator;
        $this->rateLimiter = $rateLimiter;
        $this->outbox = $outbox;
        $this->findByIdempotency = $findByIdempotency;
        $this->findById = $findById;
        $this->saveRecord = $saveRecord;
        $this->latestChecksum = $latestChecksum;
        $this->updateRecordStatus = $updateRecordStatus;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        $availabilityPct = $this->totalRequests === 0
            ? 100.0
            : round(($this->successfulRequests / $this->totalRequests) * 100.0, 4);

        return [
            'status' => 'ok',
            'feature' => R22AuthzedRebacTenantIsolationSchema::FEATURE_ID,
            'contract' => R22AuthzedRebacTenantIsolationSchema::CONTRACT_ID,
            'contract_package' => R22AuthzedRebacTenantIsolationSchema::CONTRACT_PACKAGE,
            'standalone_mode' => $this->adapter->isStandaloneMode(),
            'mtls' => $this->adapter->mtlsConfig(),
            'circuit_breaker' => $this->adapter->circuitBreaker()->metrics(),
            'outbox_pending' => $this->outbox->pendingCount(),
            'sla' => [
                'target_availability_pct' => R22AuthzedRebacTenantIsolationSchema::SLA_TARGET_AVAILABILITY_PCT,
                'current_availability_pct' => $availabilityPct,
                'total_requests' => $this->totalRequests,
                'successful_requests' => $this->successfulRequests,
                'degraded_requests' => $this->degradedRequests,
                'degraded_fallback_budget_ms' => R22AuthzedRebacTenantIsolationSchema::DEGRADED_FALLBACK_BUDGET_MS,
            ],
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * Evaluate a tenant-scoped ReBAC permission check with idempotency, rate limiting,
     * sliding-window circuit breaker, deterministic <500ms degraded fallback, and SHA-256 audit chain.
     *
     * @param list<string> $scopes
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function checkPermission(
        string $tenantId,
        string $idempotencyKey,
        array $scopes,
        array $payload,
    ): array {
        $startNs = hrtime(true);
        $this->totalRequests++;

        $cleanTenantId = R22AuthzedRebacTenantIsolationSchema::validateTenantId($tenantId);
        $cleanIdempotencyKey = R22AuthzedRebacTenantIsolationSchema::validateIdempotencyKey($idempotencyKey);

        // [SES-1] RBAC scope guard: read-only scope cannot execute permission check mutations/evaluations.
        $this->evaluator->assertScopeAllowed($scopes, ['rebac:check', 'rebac:write', 'rebac:admin', 'rebac:*']);

        $validated = R22AuthzedRebacTenantIsolationSchema::validateCheckPayload($payload, $this->evaluator);

        // [SES-1] Strict tenant boundary enforcement prior to persistence or upstream dispatch.
        $this->evaluator->assertTenantBoundary($cleanTenantId, $validated['subject'], $validated['object']);

        $requestFingerprint = hash(
            'sha256',
            ChecksumChain::canonicalize([
                'tenant_id' => $cleanTenantId,
                'subject' => $validated['subject'],
                'relation' => $validated['relation'],
                'object' => $validated['object'],
                'context' => $validated['context'],
            ]),
        );

        $existing = $this->lookupByIdempotency($cleanTenantId, $cleanIdempotencyKey);
        if ($existing !== null) {
            $existingPayload = $this->decodePayload($existing);
            $existingFingerprint = isset($existingPayload['request_fingerprint']) && is_string($existingPayload['request_fingerprint'])
                ? $existingPayload['request_fingerprint']
                : '';

            if ($existingFingerprint !== '' && !hash_equals($existingFingerprint, $requestFingerprint)) {
                throw DomainException::idempotencyConflict(
                    'Idempotency-Key already used with a different ReBAC check payload.',
                    [
                        'tenant_id' => $cleanTenantId,
                        'idempotency_key' => $cleanIdempotencyKey,
                    ],
                );
            }

            $this->successfulRequests++;

            return [
                'http_status' => 200,
                'idempotent_replay' => true,
                'id' => (string) ($existing['id'] ?? ''),
                'tenant_id' => $cleanTenantId,
                'idempotency_key' => $cleanIdempotencyKey,
                'status' => (string) ($existing['status'] ?? R22AuthzedRebacTenantIsolationSchema::STATE_EVALUATED),
                'audit_checksum' => (string) ($existing['audit_checksum'] ?? ''),
                'degraded' => (bool) ($existingPayload['degraded'] ?? false),
                'latency_ms' => round((hrtime(true) - $startNs) / 1_000_000, 3),
                'decision' => $existingPayload['decision'] ?? [],
                'cloudevent' => $existingPayload['cloudevent'] ?? [],
            ];
        }

        if (!$this->rateLimiter->consume($cleanTenantId, 1.0)) {
            throw DomainException::rateLimited(
                'Adaptive token-bucket rate limit exceeded for tenant.',
                [
                    'tenant_id' => $cleanTenantId,
                    'effective_capacity' => $this->rateLimiter->effectiveCapacity($cleanTenantId),
                ],
            );
        }

        $degraded = false;
        $backend = 'standalone';
        $fallbackReason = null;

        try {
            $remote = $this->adapter->checkRemote(
                $cleanTenantId,
                $validated,
                [
                    'X-Tenant-Id' => $cleanTenantId,
                    'Idempotency-Key' => $cleanIdempotencyKey,
                ],
            );
            $backend = isset($remote['backend']) && is_string($remote['backend']) ? $remote['backend'] : 'standalone';
        } catch (DomainException $exception) {
            if ($exception->errorCode() !== 'UPSTREAM_UNAVAILABLE') {
                throw $exception;
            }
            // [SES-2] Deterministic degraded fallback <500ms.
            $degraded = true;
            $this->degradedRequests++;
            $backend = 'local_degraded_fallback';
            $fallbackReason = $exception->getMessage();
        }

        $decision = $this->evaluator->check(
            $cleanTenantId,
            $validated['subject'],
            $validated['relation'],
            $validated['object'],
            $scopes,
        );

        $status = $degraded
            ? R22AuthzedRebacTenantIsolationSchema::STATE_DEGRADED_FALLBACK
            : (($decision['allowed'] === true)
                ? R22AuthzedRebacTenantIsolationSchema::STATE_EVALUATED
                : R22AuthzedRebacTenantIsolationSchema::STATE_DENIED);

        $incidentId = 'f09_' . substr(hash('sha256', $cleanTenantId . '|' . $cleanIdempotencyKey . '|' . $requestFingerprint), 0, 24);
        $latencyMs = round((hrtime(true) - $startNs) / 1_000_000, 3);

        $this->rateLimiter->adapt($cleanTenantId, $degraded ? 0.1 : 0.0, $latencyMs);

        $previousChecksum = $this->lookupLatestChecksum($cleanTenantId) ?? ChecksumChain::GENESIS_HASH;
        $auditBody = [
            'id' => $incidentId,
            'tenant_id' => $cleanTenantId,
            'idempotency_key' => $cleanIdempotencyKey,
            'status' => $status,
            'decision' => $decision,
            'degraded' => $degraded,
            'backend' => $backend,
            'request_fingerprint' => $requestFingerprint,
        ];
        $auditChecksum = ChecksumChain::compute($auditBody, $previousChecksum);

        $cloudEvent = R22AuthzedRebacTenantIsolationSchema::buildCloudEvent(
            $incidentId,
            $cleanTenantId,
            $status,
            [
                'incident_id' => $incidentId,
                'tenant_id' => $cleanTenantId,
                'idempotency_key' => $cleanIdempotencyKey,
                'decision' => $decision,
                'degraded' => $degraded,
                'backend' => $backend,
                'fallback_reason' => $fallbackReason,
                'latency_ms' => $latencyMs,
            ],
            $auditChecksum,
        );

        $storedPayload = [
            'request_fingerprint' => $requestFingerprint,
            'decision' => $decision,
            'degraded' => $degraded,
            'backend' => $backend,
            'fallback_reason' => $fallbackReason,
            'latency_ms' => $latencyMs,
            'previous_checksum' => $previousChecksum,
            'cloudevent' => $cloudEvent,
        ];

        $payloadJson = json_encode($storedPayload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($payloadJson)) {
            throw DomainException::validation('Unable to encode incident payload.');
        }

        $record = [
            'id' => $incidentId,
            'tenant_id' => $cleanTenantId,
            'idempotency_key' => $cleanIdempotencyKey,
            'status' => $status,
            'payload_json' => $payloadJson,
            'audit_checksum' => $auditChecksum,
        ];

        $this->persistRecord($record);
        $this->outbox->enqueue($cleanTenantId, $cleanIdempotencyKey, $cloudEvent);
        $this->successfulRequests++;

        return [
            'http_status' => 201,
            'idempotent_replay' => false,
            'id' => $incidentId,
            'tenant_id' => $cleanTenantId,
            'idempotency_key' => $cleanIdempotencyKey,
            'status' => $status,
            'audit_checksum' => $auditChecksum,
            'degraded' => $degraded,
            'latency_ms' => $latencyMs,
            'decision' => $decision,
            'cloudevent' => $cloudEvent,
        ];
    }

    /**
     * Replay pending outbox CloudEvents for a tenant.
     *
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function replayOutbox(string $tenantId, array $scopes, int $limit = 50): array
    {
        $cleanTenantId = R22AuthzedRebacTenantIsolationSchema::validateTenantId($tenantId);
        $this->evaluator->assertScopeAllowed($scopes, ['rebac:write', 'rebac:replay', 'rebac:admin', 'rebac:*']);

        $safeLimit = max(1, min(200, $limit));
        $result = $this->outbox->replay(
            $cleanTenantId,
            function (array $event): bool {
                $data = isset($event['data']) && is_array($event['data']) ? $event['data'] : [];
                $incidentId = isset($data['incident_id']) && is_string($data['incident_id']) ? $data['incident_id'] : '';
                if ($incidentId !== '') {
                    $existing = $this->lookupById($incidentId);
                    if ($existing !== null) {
                        $decoded = $this->decodePayload($existing);
                        $decoded['replayed_at'] = gmdate('Y-m-d\TH:i:s\Z');
                        $this->persistStatusUpdate(
                            $incidentId,
                            R22AuthzedRebacTenantIsolationSchema::STATE_REPLAYED,
                            $decoded,
                        );
                    }
                }

                return true;
            },
            $safeLimit,
        );

        $result['status'] = R22AuthzedRebacTenantIsolationSchema::STATE_REPLAYED;
        $result['contract'] = R22AuthzedRebacTenantIsolationSchema::CONTRACT_ID;

        return $result;
    }

    /**
     * Retrieve a reliability incident by ID with strict [SES-1] cross-tenant IDOR protection.
     *
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function getById(string $tenantId, string $id, array $scopes = ['rebac:read']): array
    {
        $cleanTenantId = R22AuthzedRebacTenantIsolationSchema::validateTenantId($tenantId);
        $this->evaluator->assertScopeAllowed(
            $scopes,
            ['rebac:read', 'rebac:check', 'rebac:write', 'rebac:admin', 'rebac:*'],
        );

        $record = $this->lookupById($id);
        if ($record === null) {
            throw DomainException::notFound('Reliability incident not found.', ['id' => $id]);
        }

        $ownerTenantId = isset($record['tenant_id']) && is_string($record['tenant_id']) ? $record['tenant_id'] : '';
        if ($ownerTenantId !== $cleanTenantId) {
            throw DomainException::tenantIsolationViolation(
                'Cross-tenant IDOR access denied.',
                [
                    'tenant_id' => $cleanTenantId,
                    'id' => $id,
                ],
            );
        }

        $payload = $this->decodePayload($record);

        return [
            'id' => (string) ($record['id'] ?? $id),
            'tenant_id' => $ownerTenantId,
            'idempotency_key' => (string) ($record['idempotency_key'] ?? ''),
            'status' => (string) ($record['status'] ?? ''),
            'audit_checksum' => (string) ($record['audit_checksum'] ?? ''),
            'degraded' => (bool) ($payload['degraded'] ?? false),
            'decision' => $payload['decision'] ?? [],
            'cloudevent' => $payload['cloudevent'] ?? [],
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function lookupByIdempotency(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->findByIdempotency !== null) {
            return ($this->findByIdempotency)($tenantId, $idempotencyKey);
        }

        $composite = $tenantId . '::' . $idempotencyKey;
        if (!isset($this->memoryIdempotencyIndex[$composite])) {
            return null;
        }

        $id = $this->memoryIdempotencyIndex[$composite];

        return $this->memoryRecordsById[$id] ?? null;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function lookupById(string $id): ?array
    {
        if ($this->findById !== null) {
            return ($this->findById)($id);
        }

        return $this->memoryRecordsById[$id] ?? null;
    }

    private function lookupLatestChecksum(string $tenantId): ?string
    {
        if ($this->latestChecksum !== null) {
            return ($this->latestChecksum)($tenantId);
        }

        return $this->memoryLatestChecksumByTenant[$tenantId] ?? null;
    }

    /**
     * @param array<string, mixed> $record
     */
    private function persistRecord(array $record): void
    {
        if ($this->saveRecord !== null) {
            ($this->saveRecord)($record);

            return;
        }

        $id = (string) $record['id'];
        $tenantId = (string) $record['tenant_id'];
        $idempotencyKey = (string) $record['idempotency_key'];
        $auditChecksum = (string) $record['audit_checksum'];

        $this->memoryRecordsById[$id] = $record;
        $this->memoryIdempotencyIndex[$tenantId . '::' . $idempotencyKey] = $id;
        $this->memoryLatestChecksumByTenant[$tenantId] = $auditChecksum;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function persistStatusUpdate(string $id, string $status, array $payload): void
    {
        if ($this->updateRecordStatus !== null) {
            ($this->updateRecordStatus)($id, $status, $payload);

            return;
        }

        if (isset($this->memoryRecordsById[$id])) {
            $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $this->memoryRecordsById[$id]['status'] = $status;
            if (is_string($encoded)) {
                $this->memoryRecordsById[$id]['payload_json'] = $encoded;
            }
        }
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    private function decodePayload(array $record): array
    {
        $raw = $record['payload_json'] ?? '';
        if (!is_string($raw) || $raw === '') {
            return [];
        }

        $decoded = json_decode($raw, true);

        return is_array($decoded) ? $decoded : [];
    }
}
