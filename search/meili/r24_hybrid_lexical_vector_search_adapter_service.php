<?php

declare(strict_types=1);

namespace Search\Meili;

use App\Repositories\SearchSyncCheckpointF14Repository;
use DateTimeImmutable;
use DateTimeZone;
use JsonException;

final class R24HybridLexicalVectorSearchAdapterService
{
    private R24HybridLexicalVectorSearchAdapterSchema $schema;
    private HybridRrfRanker $ranker;
    private TenantAuthorizer $authorizer;
    private ChecksumChain $checksumChain;
    private R24HybridLexicalVectorSearchAdapterAdapter $adapter;
    private ?SearchSyncCheckpointF14Repository $repository;

    /** @var array<string, array{id: string, tenant_id: string, idempotency_key: string, status: string, payload_json: string, audit_checksum: string, created_at: string}> */
    private array $memoryRecordsById = [];

    /** @var array<string, string> */
    private array $memoryIdByTenantKey = [];

    /** @var array<string, string> */
    private array $memoryLatestChecksumByTenant = [];

    public function __construct(
        ?R24HybridLexicalVectorSearchAdapterSchema $schema = null,
        ?HybridRrfRanker $ranker = null,
        ?TenantAuthorizer $authorizer = null,
        ?ChecksumChain $checksumChain = null,
        ?R24HybridLexicalVectorSearchAdapterAdapter $adapter = null,
        ?SearchSyncCheckpointF14Repository $repository = null
    ) {
        $this->schema = $schema ?? new R24HybridLexicalVectorSearchAdapterSchema();
        $this->ranker = $ranker ?? new HybridRrfRanker();
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->adapter = $adapter ?? new R24HybridLexicalVectorSearchAdapterAdapter(standaloneMode: true);
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => 'ok',
            'service' => 'r24-hybrid-lexical-vector-search-adapter',
            'feature' => 'R20-F14',
            'contract' => R24HybridLexicalVectorSearchAdapterSchema::CONTRACT_ID,
            'schema' => R24HybridLexicalVectorSearchAdapterSchema::CONTRACT_SCHEMA,
            'mode' => $this->adapter->isStandaloneMode() ? 'standalone' : 'meili_vector',
            'circuit_breaker' => $this->adapter->circuitState(),
            'p95_sla_ms' => $this->ranker->slaP95Ms(),
            'observed_p95_ms' => $this->ranker->p95LatencyMs(),
            'timestamp' => (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339),
        ];
    }

    /**
     * Executes tenant-isolated BM25 + quantized ANN cosine similarity with RRF fusion,
     * enforces idempotency replay/conflict, builds SHA-256 audit checksum chain + CloudEvents 1.0,
     * and falls back deterministically (<500ms) to lexical-only BM25 if vector backend is unavailable.
     *
     * @param list<string> $scopes
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function hybridSearch(
        string $tenantId,
        array $scopes,
        string $idempotencyKey,
        array $payload
    ): array {
        $startedNs = hrtime(true);

        $validTenantId = $this->authorizer->authorize($tenantId, $scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $validIdempotencyKey = $this->validateIdempotencyKey($idempotencyKey);
        $normalized = $this->schema->validateQueryPayload($payload);

        $requestFingerprint = hash('sha256', $this->checksumChain->canonicalJson($normalized));

        $existing = $this->findByTenantAndIdempotencyKey($validTenantId, $validIdempotencyKey);
        if ($existing !== null) {
            $storedPayload = $this->decodePayload($existing['payload_json']);
            $storedFingerprint = is_string($storedPayload['request_fingerprint'] ?? null)
                ? $storedPayload['request_fingerprint']
                : '';

            if (!hash_equals($storedFingerprint, $requestFingerprint)) {
                throw DomainException::conflict('Idempotency-Key was already used with a different search payload.', [
                    'idempotency_key' => $validIdempotencyKey,
                    'existing_record_id' => $existing['id'],
                ]);
            }

            return [
                'http_status' => 200,
                'replayed' => true,
                'id' => $existing['id'],
                'tenant_id' => $existing['tenant_id'],
                'idempotency_key' => $existing['idempotency_key'],
                'status' => $existing['status'],
                'audit_checksum' => $existing['audit_checksum'],
                'processing_ms' => round((hrtime(true) - $startedNs) / 1_000_000.0, 3),
                'result' => $storedPayload['result'] ?? [],
                'cloudevent' => $storedPayload['cloudevent'] ?? [],
            ];
        }

        $recordId = $this->generateRecordId($validTenantId, $validIdempotencyKey);
        $timestamp = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339);

        $degraded = false;
        $fallbackReason = null;
        $backendInfo = [];
        /** @var array<string, float>|null $externalVectorScores */
        $externalVectorScores = null;

        try {
            $backendInfo = $this->adapter->queryVectorBackend(
                [
                    'record_id' => $recordId,
                    'tenant_id' => $validTenantId,
                    'index_name' => $normalized['index_name'],
                    'query' => $normalized['query'],
                    'query_vector' => $normalized['query_vector'],
                    'top_k' => $normalized['top_k'],
                ],
                [
                    'X-Tenant-Id' => $validTenantId,
                    'Idempotency-Key' => $validIdempotencyKey,
                ]
            );

            if (isset($backendInfo['vector_scores']) && is_array($backendInfo['vector_scores'])) {
                /** @var array<string, float> $scores */
                $scores = $backendInfo['vector_scores'];
                $externalVectorScores = $scores;
            }
        } catch (DomainException $e) {
            if ($e->httpStatus() === 503) {
                $degraded = true;
                $fallbackReason = $e->getMessage();
                $backendInfo = [
                    'available' => false,
                    'mode' => 'degraded_lexical_only_fallback',
                    'fallback_reason' => $fallbackReason,
                    'circuit_state' => $this->adapter->circuitState()['state'],
                ];
            } else {
                throw $e;
            }
        }

        /** @var list<array<string, mixed>> $documents */
        $documents = $normalized['documents'];
        /** @var list<float>|null $queryVector */
        $queryVector = is_array($normalized['query_vector']) ? $normalized['query_vector'] : null;

        $ranking = $this->ranker->rank(
            tenantId: $validTenantId,
            query: (string) $normalized['query'],
            documents: $documents,
            queryVector: $queryVector,
            externalVectorScores: $externalVectorScores,
            topK: (int) $normalized['top_k'],
            rrfK: (int) $normalized['rrf_k'],
            lexicalOnly: $degraded
        );

        $status = $degraded ? 'degraded' : 'processed';

        $resultBody = [
            'contract_id' => R24HybridLexicalVectorSearchAdapterSchema::CONTRACT_ID,
            'contract_schema' => R24HybridLexicalVectorSearchAdapterSchema::CONTRACT_SCHEMA,
            'index_name' => $normalized['index_name'],
            'query' => $normalized['query'],
            'degraded' => $degraded,
            'fallback_reason' => $fallbackReason,
            'backend' => $backendInfo,
            'ranking' => $ranking,
        ];

        $previousChecksum = $this->latestChecksumForTenant($validTenantId);
        $checksumPayload = [
            'id' => $recordId,
            'tenant_id' => $validTenantId,
            'idempotency_key' => $validIdempotencyKey,
            'status' => $status,
            'request_fingerprint' => $requestFingerprint,
            'result' => $resultBody,
        ];
        $auditChecksum = $this->checksumChain->compute($checksumPayload, $previousChecksum);

        $cloudEvent = $this->schema->buildCloudEvent(
            $recordId,
            $validTenantId,
            $resultBody,
            $auditChecksum,
            $timestamp
        );

        $storedEnvelope = [
            'request_fingerprint' => $requestFingerprint,
            'previous_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
            'result' => $resultBody,
            'cloudevent' => $cloudEvent,
        ];

        $payloadJson = $this->encodePayload($storedEnvelope);

        $this->persistRecord([
            'id' => $recordId,
            'tenant_id' => $validTenantId,
            'idempotency_key' => $validIdempotencyKey,
            'status' => $status,
            'payload_json' => $payloadJson,
            'audit_checksum' => $auditChecksum,
        ]);

        return [
            'http_status' => 201,
            'replayed' => false,
            'id' => $recordId,
            'tenant_id' => $validTenantId,
            'idempotency_key' => $validIdempotencyKey,
            'status' => $status,
            'audit_checksum' => $auditChecksum,
            'previous_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
            'processing_ms' => round((hrtime(true) - $startedNs) / 1_000_000.0, 3),
            'result' => $resultBody,
            'cloudevent' => $cloudEvent,
        ];
    }

    /**
     * Persists a tenant-scoped search index synchronization checkpoint with SHA-256 chain + CloudEvents 1.0.
     *
     * @param list<string> $scopes
     * @param array<string, mixed> $checkpointPayload
     * @return array<string, mixed>
     */
    public function syncCheckpoint(
        string $tenantId,
        array $scopes,
        string $idempotencyKey,
        array $checkpointPayload
    ): array {
        $startedNs = hrtime(true);

        $validTenantId = $this->authorizer->authorize($tenantId, $scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $validIdempotencyKey = $this->validateIdempotencyKey($idempotencyKey);
        $normalized = $this->schema->validateCheckpointPayload($checkpointPayload);

        $requestFingerprint = hash('sha256', $this->checksumChain->canonicalJson($normalized));

        $existing = $this->findByTenantAndIdempotencyKey($validTenantId, $validIdempotencyKey);
        if ($existing !== null) {
            $storedPayload = $this->decodePayload($existing['payload_json']);
            $storedFingerprint = is_string($storedPayload['request_fingerprint'] ?? null)
                ? $storedPayload['request_fingerprint']
                : '';

            if (!hash_equals($storedFingerprint, $requestFingerprint)) {
                throw DomainException::conflict('Idempotency-Key was already used with a different checkpoint payload.', [
                    'idempotency_key' => $validIdempotencyKey,
                    'existing_record_id' => $existing['id'],
                ]);
            }

            return [
                'http_status' => 200,
                'replayed' => true,
                'id' => $existing['id'],
                'tenant_id' => $existing['tenant_id'],
                'idempotency_key' => $existing['idempotency_key'],
                'status' => $existing['status'],
                'audit_checksum' => $existing['audit_checksum'],
                'processing_ms' => round((hrtime(true) - $startedNs) / 1_000_000.0, 3),
                'result' => $storedPayload['result'] ?? [],
                'cloudevent' => $storedPayload['cloudevent'] ?? [],
            ];
        }

        $recordId = $this->generateRecordId($validTenantId, $validIdempotencyKey);
        $timestamp = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339);
        $status = 'synced';

        $resultBody = [
            'contract_id' => R24HybridLexicalVectorSearchAdapterSchema::CONTRACT_ID,
            'contract_schema' => R24HybridLexicalVectorSearchAdapterSchema::CONTRACT_SCHEMA,
            'operation' => 'sync_checkpoint',
            'index_name' => $normalized['index_name'],
            'cursor' => $normalized['cursor'],
            'indexed_documents' => $normalized['indexed_documents'],
        ];

        $previousChecksum = $this->latestChecksumForTenant($validTenantId);
        $checksumPayload = [
            'id' => $recordId,
            'tenant_id' => $validTenantId,
            'idempotency_key' => $validIdempotencyKey,
            'status' => $status,
            'request_fingerprint' => $requestFingerprint,
            'result' => $resultBody,
        ];
        $auditChecksum = $this->checksumChain->compute($checksumPayload, $previousChecksum);

        $cloudEvent = $this->schema->buildCloudEvent(
            $recordId,
            $validTenantId,
            $resultBody,
            $auditChecksum,
            $timestamp
        );

        $storedEnvelope = [
            'request_fingerprint' => $requestFingerprint,
            'previous_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
            'result' => $resultBody,
            'cloudevent' => $cloudEvent,
        ];

        $this->persistRecord([
            'id' => $recordId,
            'tenant_id' => $validTenantId,
            'idempotency_key' => $validIdempotencyKey,
            'status' => $status,
            'payload_json' => $this->encodePayload($storedEnvelope),
            'audit_checksum' => $auditChecksum,
        ]);

        return [
            'http_status' => 201,
            'replayed' => false,
            'id' => $recordId,
            'tenant_id' => $validTenantId,
            'idempotency_key' => $validIdempotencyKey,
            'status' => $status,
            'audit_checksum' => $auditChecksum,
            'previous_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
            'processing_ms' => round((hrtime(true) - $startedNs) / 1_000_000.0, 3),
            'result' => $resultBody,
            'cloudevent' => $cloudEvent,
        ];
    }

    /**
     * Retrieves a search checkpoint/query record by ID with strict SES-1 tenant ownership enforcement.
     *
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function getById(string $tenantId, array $scopes, string $id): array
    {
        $validTenantId = $this->authorizer->authorize($tenantId, $scopes, TenantAuthorizer::SCOPE_READ);
        $trimmedId = trim($id);

        if ($trimmedId === '') {
            throw DomainException::validation('Search checkpoint id is required.');
        }

        $record = $this->findById($trimmedId);
        if ($record === null) {
            throw DomainException::notFound('Search checkpoint record not found.', [
                'id' => $trimmedId,
            ]);
        }

        $this->authorizer->assertTenantOwnership($validTenantId, $record['tenant_id']);

        $decoded = $this->decodePayload($record['payload_json']);

        return [
            'id' => $record['id'],
            'tenant_id' => $record['tenant_id'],
            'idempotency_key' => $record['idempotency_key'],
            'status' => $record['status'],
            'audit_checksum' => $record['audit_checksum'],
            'previous_checksum' => $decoded['previous_checksum'] ?? ChecksumChain::GENESIS_HASH,
            'result' => $decoded['result'] ?? [],
            'cloudevent' => $decoded['cloudevent'] ?? [],
        ];
    }

    private function validateIdempotencyKey(string $idempotencyKey): string
    {
        $trimmed = trim($idempotencyKey);
        if ($trimmed === '' || strlen($trimmed) > 128) {
            throw DomainException::validation('Idempotency-Key header is required and must be 1..128 characters.', [
                'header' => 'Idempotency-Key',
            ]);
        }

        if (preg_match('/^[a-zA-Z0-9._:-]{1,128}$/', $trimmed) !== 1) {
            throw DomainException::validation('Idempotency-Key contains invalid characters.', [
                'header' => 'Idempotency-Key',
            ]);
        }

        return $trimmed;
    }

    private function generateRecordId(string $tenantId, string $idempotencyKey): string
    {
        $hash = hash('sha256', $tenantId . '|' . $idempotencyKey . '|' . (string) hrtime(true));

        return 'f14_' . substr($hash, 0, 28);
    }

    /**
     * @return array{id: string, tenant_id: string, idempotency_key: string, status: string, payload_json: string, audit_checksum: string}|null
     */
    private function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->repository !== null) {
            $model = $this->repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
            if ($model === null) {
                return null;
            }

            return [
                'id' => $model->id,
                'tenant_id' => $model->tenant_id,
                'idempotency_key' => $model->idempotency_key,
                'status' => $model->status,
                'payload_json' => $model->payload_json,
                'audit_checksum' => $model->audit_checksum,
            ];
        }

        $compositeKey = $tenantId . "\0" . $idempotencyKey;
        $recordId = $this->memoryIdByTenantKey[$compositeKey] ?? null;

        return $recordId !== null ? ($this->memoryRecordsById[$recordId] ?? null) : null;
    }

    /**
     * @return array{id: string, tenant_id: string, idempotency_key: string, status: string, payload_json: string, audit_checksum: string}|null
     */
    private function findById(string $id): ?array
    {
        if ($this->repository !== null) {
            $model = $this->repository->findById($id);
            if ($model === null) {
                return null;
            }

            return [
                'id' => $model->id,
                'tenant_id' => $model->tenant_id,
                'idempotency_key' => $model->idempotency_key,
                'status' => $model->status,
                'payload_json' => $model->payload_json,
                'audit_checksum' => $model->audit_checksum,
            ];
        }

        return $this->memoryRecordsById[$id] ?? null;
    }

    private function latestChecksumForTenant(string $tenantId): ?string
    {
        if ($this->repository !== null) {
            return $this->repository->latestChecksumForTenant($tenantId);
        }

        return $this->memoryLatestChecksumByTenant[$tenantId] ?? null;
    }

    /**
     * @param array{id: string, tenant_id: string, idempotency_key: string, status: string, payload_json: string, audit_checksum: string} $attributes
     */
    private function persistRecord(array $attributes): void
    {
        if ($this->repository !== null) {
            $this->repository->create($attributes);

            return;
        }

        $record = $attributes;
        $record['created_at'] = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339);
        $this->memoryRecordsById[$attributes['id']] = $record;
        $this->memoryIdByTenantKey[$attributes['tenant_id'] . "\0" . $attributes['idempotency_key']] = $attributes['id'];
        $this->memoryLatestChecksumByTenant[$attributes['tenant_id']] = $attributes['audit_checksum'];
    }

    /**
     * @param array<string, mixed> $data
     */
    private function encodePayload(array $data): string
    {
        try {
            return json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw DomainException::validation('Unable to encode search checkpoint payload.', [
                'reason' => $e->getMessage(),
            ]);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function decodePayload(string $json): array
    {
        try {
            $decoded = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw DomainException::validation('Stored search checkpoint payload is corrupted.', [
                'reason' => $e->getMessage(),
            ]);
        }

        return is_array($decoded) ? $decoded : [];
    }
}
