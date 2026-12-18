<?php

declare(strict_types=1);

namespace Telemetry\Otel;

use App\Repositories\TelemetrySloWindowF11Repository;
use DateTimeImmutable;
use DateTimeZone;
use JsonException;

final class R07TelemetryErrorUsageMeteringHookService
{
    private R07TelemetryErrorUsageMeteringHookSchema $schema;
    private AdaptiveTraceSampler $sampler;
    private SloWindowAggregator $aggregator;
    private TenantAuthorizer $authorizer;
    private ChecksumChain $checksumChain;
    private R07TelemetryErrorUsageMeteringHookAdapter $adapter;
    private ?TelemetrySloWindowF11Repository $repository;

    /** @var array<string, array{id: string, tenant_id: string, idempotency_key: string, status: string, payload_json: string, audit_checksum: string, created_at: string}> */
    private array $memoryRecordsById = [];

    /** @var array<string, string> */
    private array $memoryIdByTenantKey = [];

    /** @var array<string, string> */
    private array $memoryLatestChecksumByTenant = [];

    public function __construct(
        ?R07TelemetryErrorUsageMeteringHookSchema $schema = null,
        ?AdaptiveTraceSampler $sampler = null,
        ?SloWindowAggregator $aggregator = null,
        ?TenantAuthorizer $authorizer = null,
        ?ChecksumChain $checksumChain = null,
        ?R07TelemetryErrorUsageMeteringHookAdapter $adapter = null,
        ?TelemetrySloWindowF11Repository $repository = null
    ) {
        $this->schema = $schema ?? new R07TelemetryErrorUsageMeteringHookSchema();
        $this->sampler = $sampler ?? new AdaptiveTraceSampler();
        $this->aggregator = $aggregator ?? new SloWindowAggregator();
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->adapter = $adapter ?? new R07TelemetryErrorUsageMeteringHookAdapter(standaloneMode: true);
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => 'ok',
            'service' => 'r07-telemetry-error-usage-metering-hook',
            'feature' => 'R20-F11',
            'contract' => R07TelemetryErrorUsageMeteringHookSchema::CONTRACT_ID,
            'schema' => R07TelemetryErrorUsageMeteringHookSchema::CONTRACT_SCHEMA,
            'mode' => $this->adapter->isStandaloneMode() ? 'standalone' : 'otlp',
            'circuit_breaker' => $this->adapter->circuitState(),
            'cpu_overhead_sla_pct' => SloWindowAggregator::MAX_CPU_OVERHEAD_PCT,
            'timestamp' => (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339),
        ];
    }

    /**
     * Ingests telemetry spans, applies head+tail adaptive sampling, computes SLO burn-rate
     * and usage metering, enforces idempotency, builds SHA-256 checksum chain + CloudEvents 1.0,
     * and falls back deterministically (<500ms) when upstream collector is unavailable.
     *
     * @param list<string> $scopes
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function ingestTelemetry(
        string $tenantId,
        array $scopes,
        string $idempotencyKey,
        array $payload
    ): array {
        $startedNs = hrtime(true);

        $validTenantId = $this->authorizer->authorize($tenantId, $scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $validIdempotencyKey = $this->validateIdempotencyKey($idempotencyKey);
        $normalized = $this->schema->validateIngestPayload($payload);

        $requestFingerprint = hash('sha256', $this->checksumChain->canonicalJson($normalized));

        $existing = $this->findByTenantAndIdempotencyKey($validTenantId, $validIdempotencyKey);
        if ($existing !== null) {
            $storedPayload = $this->decodePayload($existing['payload_json']);
            $storedFingerprint = is_string($storedPayload['request_fingerprint'] ?? null)
                ? $storedPayload['request_fingerprint']
                : '';

            if (!hash_equals($storedFingerprint, $requestFingerprint)) {
                throw DomainException::conflict('Idempotency-Key was already used with a different telemetry payload.', [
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

        /** @var list<array<string, mixed>> $spans */
        $spans = $normalized['spans'];
        /** @var array<string, mixed> $usageMetrics */
        $usageMetrics = $normalized['usage_metrics'];
        /** @var array<string, mixed> $sloConfig */
        $sloConfig = $normalized['slo_config'];
        $observedCpuOverhead = is_float($normalized['observed_cpu_overhead_pct'])
            ? $normalized['observed_cpu_overhead_pct']
            : null;
        $windowSeconds = (int) $normalized['window_seconds'];

        $samplingResult = $this->sampler->sample($spans, $sloConfig);
        $sloAggregation = $this->aggregator->aggregate(
            $spans,
            $usageMetrics,
            $sloConfig,
            $observedCpuOverhead,
            $windowSeconds
        );

        $recordId = $this->generateRecordId($validTenantId, $validIdempotencyKey);
        $timestamp = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339);

        $degraded = false;
        $fallbackReason = null;
        $delivery = [];

        try {
            $delivery = $this->adapter->export(
                [
                    'record_id' => $recordId,
                    'tenant_id' => $validTenantId,
                    'service_name' => $normalized['service_name'],
                    'environment' => $normalized['environment'],
                    'sampled_spans' => $samplingResult['sampled_spans'],
                    'slo' => $sloAggregation['slo'],
                    'usage_metering' => $sloAggregation['usage_metering'],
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

        $status = $degraded ? 'degraded' : 'processed';

        $resultBody = [
            'contract_id' => R07TelemetryErrorUsageMeteringHookSchema::CONTRACT_ID,
            'contract_schema' => R07TelemetryErrorUsageMeteringHookSchema::CONTRACT_SCHEMA,
            'service_name' => $normalized['service_name'],
            'environment' => $normalized['environment'],
            'degraded' => $degraded,
            'fallback_reason' => $fallbackReason,
            'sampling' => $samplingResult,
            'slo_window' => $sloAggregation,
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
     * Retrieves a telemetry SLO window record by ID with strict SES-1 tenant ownership enforcement.
     *
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function getById(string $tenantId, array $scopes, string $id): array
    {
        $validTenantId = $this->authorizer->authorize($tenantId, $scopes, TenantAuthorizer::SCOPE_READ);
        $trimmedId = trim($id);

        if ($trimmedId === '') {
            throw DomainException::validation('Telemetry window id is required.');
        }

        $record = $this->findById($trimmedId);
        if ($record === null) {
            throw DomainException::notFound('Telemetry SLO window record not found.', [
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

        return 'f11_' . substr($hash, 0, 28);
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
            throw DomainException::validation('Unable to encode telemetry window payload.', [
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
            throw DomainException::validation('Stored telemetry window payload is corrupted.', [
                'reason' => $e->getMessage(),
            ]);
        }

        return is_array($decoded) ? $decoded : [];
    }
}
