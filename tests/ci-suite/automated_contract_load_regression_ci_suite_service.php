<?php

declare(strict_types=1);

namespace CiSuite\Quality;

use App\Repositories\CiQualitySnapshotF15Repository;
use DateTimeImmutable;
use DateTimeZone;
use JsonException;

final class AutomatedContractLoadRegressionCiSuiteService
{
    private AutomatedContractLoadRegressionCiSuiteSchema $schema;
    private SchemaDriftDetector $driftDetector;
    private IdorPropertyFuzzer $idorFuzzer;
    private TenantAuthorizer $authorizer;
    private ChecksumChain $checksumChain;
    private AutomatedContractLoadRegressionCiSuiteAdapter $adapter;
    private ?CiQualitySnapshotF15Repository $repository;

    /** @var array<string, array{id: string, tenant_id: string, idempotency_key: string, status: string, payload_json: string, audit_checksum: string, created_at: string}> */
    private array $memoryRecordsById = [];

    /** @var array<string, string> */
    private array $memoryIdByTenantKey = [];

    /** @var array<string, string> */
    private array $memoryLatestChecksumByTenant = [];

    public function __construct(
        ?AutomatedContractLoadRegressionCiSuiteSchema $schema = null,
        ?SchemaDriftDetector $driftDetector = null,
        ?IdorPropertyFuzzer $idorFuzzer = null,
        ?TenantAuthorizer $authorizer = null,
        ?ChecksumChain $checksumChain = null,
        ?AutomatedContractLoadRegressionCiSuiteAdapter $adapter = null,
        ?CiQualitySnapshotF15Repository $repository = null
    ) {
        $this->schema = $schema ?? new AutomatedContractLoadRegressionCiSuiteSchema();
        $this->driftDetector = $driftDetector ?? new SchemaDriftDetector();
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
        $this->idorFuzzer = $idorFuzzer ?? new IdorPropertyFuzzer($this->authorizer);
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->adapter = $adapter ?? new AutomatedContractLoadRegressionCiSuiteAdapter(standaloneMode: true);
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => 'ok',
            'service' => 'automated-contract-load-regression-ci-suite',
            'feature' => 'R20-F15',
            'contract' => AutomatedContractLoadRegressionCiSuiteSchema::CONTRACT_ID,
            'schema' => AutomatedContractLoadRegressionCiSuiteSchema::CONTRACT_SCHEMA,
            'mode' => $this->adapter->isStandaloneMode() ? 'standalone' : 'broker',
            'circuit_breaker' => $this->adapter->circuitState(),
            'runtime_sla_budget_seconds' => IdorPropertyFuzzer::MAX_RUNTIME_SLA_SECONDS,
            'timestamp' => (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339),
        ];
    }

    /**
     * Runs the hermetic fixture runner, property-based IDOR fuzzing generator,
     * Pact/OpenAPI schema drift detector, and < 480s CI runtime SLA validator,
     * with idempotency replay/conflict, SHA-256 checksum chain, CloudEvents 1.0,
     * and deterministic degraded fallback (< 500ms).
     *
     * @param list<string> $scopes
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function runQualityGate(
        string $tenantId,
        array $scopes,
        string $idempotencyKey,
        array $payload
    ): array {
        $startedNs = hrtime(true);

        $validTenantId = $this->authorizer->authorize($tenantId, $scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $validIdempotencyKey = $this->validateIdempotencyKey($idempotencyKey);
        $normalized = $this->schema->validateRunPayload($payload);

        $requestFingerprint = hash('sha256', $this->checksumChain->canonicalJson($normalized));

        $existing = $this->findByTenantAndIdempotencyKey($validTenantId, $validIdempotencyKey);
        if ($existing !== null) {
            $storedPayload = $this->decodePayload($existing['payload_json']);
            $storedFingerprint = is_string($storedPayload['request_fingerprint'] ?? null)
                ? $storedPayload['request_fingerprint']
                : '';

            if (!hash_equals($storedFingerprint, $requestFingerprint)) {
                throw DomainException::conflict('Idempotency-Key was already used with a different CI suite payload.', [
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

        /** @var list<array{name: string, kind: string, duration_seconds: float, passed: bool}> $fixtures */
        $fixtures = $normalized['fixtures'];
        /** @var array<string, mixed> $baselineSchema */
        $baselineSchema = $normalized['baseline_schema'];
        /** @var array<string, mixed> $candidateSchema */
        $candidateSchema = $normalized['candidate_schema'];
        /** @var array{target_tenants: list<string>, vector_count: int, seed: string} $idorConfig */
        $idorConfig = $normalized['idor_fuzz_config'];

        $fixtureSummary = $this->idorFuzzer->runHermeticFixtures($fixtures);
        $schemaDrift = $this->driftDetector->compare($baselineSchema, $candidateSchema);
        $idorFuzz = $this->idorFuzzer->runIdorFuzzMatrix(
            $validTenantId,
            $idorConfig['target_tenants'],
            $idorConfig['vector_count'],
            $idorConfig['seed']
        );

        $observedRuntimeSeconds = is_float($normalized['observed_runtime_seconds'])
            ? $normalized['observed_runtime_seconds']
            : $fixtureSummary['total_duration_seconds'];
        $overrideBudget = is_float($normalized['runtime_sla_budget_seconds'])
            ? $normalized['runtime_sla_budget_seconds']
            : null;
        $runtimeSla = $this->idorFuzzer->evaluateRuntimeSla($observedRuntimeSeconds, $overrideBudget);

        $gatePassed = $fixtureSummary['hermetic_all_passed']
            && !$schemaDrift['has_breaking_drift']
            && $idorFuzz['all_denied']
            && $runtimeSla['within_sla'];

        $recordId = $this->generateRecordId($validTenantId, $validIdempotencyKey);
        $timestamp = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339);

        $degraded = false;
        $fallbackReason = null;
        $delivery = [];

        try {
            $delivery = $this->adapter->publish(
                [
                    'record_id' => $recordId,
                    'tenant_id' => $validTenantId,
                    'suite_name' => $normalized['suite_name'],
                    'git_sha' => $normalized['git_sha'],
                    'gate_passed' => $gatePassed,
                    'schema_drift' => $schemaDrift,
                    'idor_fuzz' => $idorFuzz,
                    'runtime_sla' => $runtimeSla,
                ],
                [
                    'X-Tenant-Id' => $validTenantId,
                    'Idempotency-Key' => $validIdempotencyKey,
                ]
            );
        } catch (DomainException $e) {
            if ($e->httpStatus() === 503) {
                $degraded = true;
                $fallbackReason = $e->getMessage();
                $delivery = [
                    'delivered' => false,
                    'mode' => 'degraded_local_fallback',
                    'fallback_reason' => $fallbackReason,
                    'circuit_state' => $this->adapter->circuitState()['state'],
                ];
            } else {
                throw $e;
            }
        }

        if ($degraded) {
            $status = 'degraded';
        } elseif ($gatePassed) {
            $status = 'passed';
        } else {
            $status = 'failed';
        }

        $resultBody = [
            'contract_id' => AutomatedContractLoadRegressionCiSuiteSchema::CONTRACT_ID,
            'contract_schema' => AutomatedContractLoadRegressionCiSuiteSchema::CONTRACT_SCHEMA,
            'suite_name' => $normalized['suite_name'],
            'git_sha' => $normalized['git_sha'],
            'gate_passed' => $gatePassed,
            'degraded' => $degraded,
            'fallback_reason' => $fallbackReason,
            'hermetic_fixtures' => $fixtureSummary,
            'schema_drift' => $schemaDrift,
            'idor_fuzz' => $idorFuzz,
            'runtime_sla' => $runtimeSla,
            'delivery' => $delivery,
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
     * Retrieves a CI quality snapshot record by ID with strict SES-1 tenant ownership enforcement.
     *
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function getById(string $tenantId, array $scopes, string $id): array
    {
        $validTenantId = $this->authorizer->authorize($tenantId, $scopes, TenantAuthorizer::SCOPE_READ);
        $trimmedId = trim($id);

        if ($trimmedId === '') {
            throw DomainException::validation('CI quality snapshot id is required.');
        }

        $record = $this->findById($trimmedId);
        if ($record === null) {
            throw DomainException::notFound('CI quality snapshot record not found.', [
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

        return 'f15_' . substr($hash, 0, 28);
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
            throw DomainException::validation('Unable to encode CI quality snapshot payload.', [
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
            throw DomainException::validation('Stored CI quality snapshot payload is corrupted.', [
                'reason' => $e->getMessage(),
            ]);
        }

        return is_array($decoded) ? $decoded : [];
    }
}
