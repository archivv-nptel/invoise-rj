<?php

declare(strict_types=1);

namespace Integrations\N8n;

use App\Repositories\CloudEventsOutboxF13Repository;
use DateTimeImmutable;
use DateTimeZone;
use JsonException;

final class R03CloudEventsDurableWorkflowBridgeService
{
    public const DEGRADED_SLA_MS = 500.0;

    private R03CloudEventsDurableWorkflowBridgeSchema $schema;

    private R03CloudEventsDurableWorkflowBridgeAdapter $adapter;

    private CloudEventSigner $signer;

    private TransactionalOutboxPoller $poller;

    private ?CloudEventsOutboxF13Repository $repository;

    /** @var array<string, array<string, mixed>> */
    private array $memoryStore = [];

    public function __construct(
        R03CloudEventsDurableWorkflowBridgeSchema $schema,
        R03CloudEventsDurableWorkflowBridgeAdapter $adapter,
        CloudEventSigner $signer,
        TransactionalOutboxPoller $poller,
        ?CloudEventsOutboxF13Repository $repository = null
    ) {
        $this->schema = $schema;
        $this->adapter = $adapter;
        $this->signer = $signer;
        $this->poller = $poller;
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => $this->adapter->isCircuitOpen() ? 'degraded' : 'ok',
            'service' => 'r03-cloudevents-durable-workflow-bridge',
            'feature_id' => 'R20-F13',
            'contract' => $this->schema->metadata(),
            'adapter' => $this->adapter->status(),
            'sla' => [
                'enqueue_ms' => TransactionalOutboxPoller::ENQUEUE_SLA_MS,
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
    public function enqueueEvent(
        ?string $tenantIdHeader,
        array $scopes,
        ?string $idempotencyKeyHeader,
        array $input
    ): array {
        $startedAt = hrtime(true);

        $tenantId = TenantAuthorizer::validateTenantId($tenantIdHeader);
        TenantAuthorizer::assertScope($scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $idempotencyKey = $this->schema->validateIdempotencyKey($idempotencyKeyHeader);
        $validated = $this->schema->validateEnqueueInput($input);

        if ($validated['target_url'] !== null) {
            $this->adapter->assertSafeTargetUrl($validated['target_url']);
        }

        $requestFingerprint = ChecksumChain::payloadHash([
            'workflow_key' => $validated['workflow_key'],
            'subject' => $validated['subject'],
            'target_url' => $validated['target_url'],
            'data' => $validated['data'],
        ]);

        $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        if ($existing !== null) {
            $existingPayload = $this->decodePayload($existing['payload_json']);
            $existingFingerprint = isset($existingPayload['request_fingerprint']) && is_string($existingPayload['request_fingerprint'])
                ? $existingPayload['request_fingerprint']
                : '';

            if (! hash_equals($existingFingerprint, $requestFingerprint)) {
                throw DomainException::conflict('Idempotency-Key already used with a different payload.', [
                    'idempotency_key' => $idempotencyKey,
                    'existing_event_id' => $existing['id'],
                ], 'IDEMPOTENCY_PAYLOAD_CONFLICT');
            }

            $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

            return [
                'http_status' => 200,
                'replayed' => true,
                'enqueue_latency_ms' => $elapsedMs,
                'sla_met' => $elapsedMs < TransactionalOutboxPoller::ENQUEUE_SLA_MS,
                'event' => $this->formatPublicRecord($existing, $existingPayload),
            ];
        }

        $previousChecksum = $this->getLatestAuditChecksum($tenantId);
        $recordId = 'ce_' . bin2hex(random_bytes(12));

        $prepared = $this->poller->prepareOutboxRecord(
            recordId: $recordId,
            tenantId: $tenantId,
            idempotencyKey: $idempotencyKey,
            workflowKey: $validated['workflow_key'],
            subject: $validated['subject'],
            data: $validated['data'],
            previousChecksum: $previousChecksum,
            targetUrl: $validated['target_url']
        );

        /** @var array<string, mixed> $payload */
        $payload = $prepared['payload'];
        if (isset($payload['delivery']) && is_array($payload['delivery'])) {
            $payload['delivery']['max_attempts'] = $validated['max_attempts'];
        }
        $auditChecksum = ChecksumChain::compute($previousChecksum, $tenantId, $recordId, $payload);

        $stored = $this->createRecord([
            'id' => $recordId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => TransactionalOutboxPoller::STATUS_PENDING,
            'payload_json' => $this->encodePayload($payload),
            'audit_checksum' => $auditChecksum,
        ]);

        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'http_status' => 201,
            'replayed' => false,
            'enqueue_latency_ms' => $elapsedMs,
            'sla_met' => $elapsedMs < TransactionalOutboxPoller::ENQUEUE_SLA_MS,
            'event' => $this->formatPublicRecord($stored, $payload),
        ];
    }

    /**
     * @param list<string> $scopes
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public function pollOutbox(?string $tenantIdHeader, array $scopes, array $options = []): array
    {
        $startedAt = hrtime(true);

        $tenantId = TenantAuthorizer::validateTenantId($tenantIdHeader);
        TenantAuthorizer::assertScope($scopes, TenantAuthorizer::SCOPE_EXECUTE);
        $validated = $this->schema->validatePollInput($options);

        $pendingRows = $this->fetchPollableRecords($tenantId, $validated['batch_size']);

        if ($validated['force_degraded'] || $this->adapter->isCircuitOpen()) {
            return $this->buildDegradedFallbackResponse($tenantId, $pendingRows, $startedAt);
        }

        $batchInputs = [];
        foreach ($pendingRows as $row) {
            $batchInputs[] = [
                'id' => $row['id'],
                'tenant_id' => $row['tenant_id'],
                'idempotency_key' => $row['idempotency_key'],
                'status' => $row['status'],
                'payload' => $this->decodePayload($row['payload_json']),
                'audit_checksum' => $row['audit_checksum'],
            ];
        }

        $simulateFailure = $validated['simulate_failure'];
        $batchResult = $this->poller->processBatch(
            $batchInputs,
            function (array $envelope, array $record) use ($simulateFailure): array {
                $payload = isset($record['payload']) && is_array($record['payload']) ? $record['payload'] : [];
                $targetUrl = isset($payload['target_url']) && is_string($payload['target_url']) ? $payload['target_url'] : null;

                return $this->adapter->dispatch($envelope, $targetUrl, [
                    'simulate_failure' => $simulateFailure,
                ]);
            }
        );

        $updatedPublic = [];
        /** @var list<array<string, mixed>> $updatedRecords */
        $updatedRecords = $batchResult['updated_records'];
        foreach ($updatedRecords as $updated) {
            $recordId = (string) $updated['id'];
            $newStatus = (string) $updated['status'];
            /** @var array<string, mixed> $newPayload */
            $newPayload = $updated['payload'];

            $previousChecksum = $this->getLatestAuditChecksum($tenantId);
            $newPayload['previous_checksum'] = $previousChecksum ?? ChecksumChain::GENESIS_HASH;
            $newChecksum = ChecksumChain::compute($previousChecksum, $tenantId, $recordId, $newPayload);

            $saved = $this->updateRecord(
                $recordId,
                $newStatus,
                $this->encodePayload($newPayload),
                $newChecksum
            );
            $updatedPublic[] = $this->formatPublicRecord($saved, $newPayload);
        }

        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'http_status' => 200,
            'degraded' => false,
            'tenant_id' => $tenantId,
            'contract_id' => R03CloudEventsDurableWorkflowBridgeSchema::CONTRACT_ID,
            'circuit_state' => $this->adapter->getCircuitState(),
            'summary' => [
                'processed' => $batchResult['processed'],
                'delivered' => $batchResult['delivered'],
                'retried' => $batchResult['retried'],
                'dlq' => $batchResult['dlq'],
                'deduplicated' => $batchResult['deduplicated'],
                'skipped' => $batchResult['skipped'],
            ],
            'latency_ms' => $elapsedMs,
            'events' => $updatedPublic,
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
            throw DomainException::notFound('CloudEvents outbox record not found.', [
                'id' => $id,
            ], 'OUTBOX_RECORD_NOT_FOUND');
        }

        TenantAuthorizer::assertTenantOwnership($tenantId, (string) $record['tenant_id']);

        $payload = $this->decodePayload((string) $record['payload_json']);

        return [
            'http_status' => 200,
            'event' => $this->formatPublicRecord($record, $payload),
        ];
    }

    /**
     * @param list<array<string, mixed>> $pendingRows
     * @return array<string, mixed>
     */
    private function buildDegradedFallbackResponse(string $tenantId, array $pendingRows, int $startedAt): array
    {
        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'http_status' => 200,
            'degraded' => true,
            'fallback_mode' => 'durable_outbox_hold',
            'reason' => 'n8n workflow bridge unavailable or circuit breaker open; events retained durably in outbox.',
            'tenant_id' => $tenantId,
            'contract_id' => R03CloudEventsDurableWorkflowBridgeSchema::CONTRACT_ID,
            'circuit_state' => $this->adapter->getCircuitState(),
            'queued_count' => count($pendingRows),
            'latency_ms' => $elapsedMs,
            'degraded_sla_met' => $elapsedMs < self::DEGRADED_SLA_MS,
            'summary' => [
                'processed' => 0,
                'delivered' => 0,
                'retried' => 0,
                'dlq' => 0,
                'deduplicated' => 0,
                'skipped' => count($pendingRows),
            ],
            'events' => [],
        ];
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function formatPublicRecord(array $record, array $payload): array
    {
        $envelope = isset($payload['cloudevent']) && is_array($payload['cloudevent']) ? $payload['cloudevent'] : [];
        $delivery = isset($payload['delivery']) && is_array($payload['delivery']) ? $payload['delivery'] : [];

        return [
            'id' => (string) $record['id'],
            'tenant_id' => (string) $record['tenant_id'],
            'idempotency_key' => (string) $record['idempotency_key'],
            'status' => (string) $record['status'],
            'workflow_key' => isset($payload['workflow_key']) && is_string($payload['workflow_key']) ? $payload['workflow_key'] : '',
            'subject' => isset($payload['subject']) && is_string($payload['subject']) ? $payload['subject'] : '',
            'audit_checksum' => (string) $record['audit_checksum'],
            'signature_valid' => $this->signer->verifyEnvelope($envelope),
            'cloudevent' => $envelope,
            'delivery' => $delivery,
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
     * @return array<string, mixed>
     */
    private function updateRecord(string $id, string $status, string $payloadJson, string $auditChecksum): array
    {
        if ($this->repository !== null) {
            return $this->repository->updateDeliveryState($id, $status, $payloadJson, $auditChecksum);
        }

        $existing = $this->memoryStore[$id] ?? [];
        $existing['status'] = $status;
        $existing['payload_json'] = $payloadJson;
        $existing['audit_checksum'] = $auditChecksum;
        $this->memoryStore[$id] = $existing;

        return $existing;
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function fetchPollableRecords(string $tenantId, int $limit): array
    {
        if ($this->repository !== null) {
            return $this->repository->fetchPollableForTenant($tenantId, $limit);
        }

        $rows = [];
        foreach ($this->memoryStore as $record) {
            if (
                $record['tenant_id'] === $tenantId
                && in_array($record['status'], [TransactionalOutboxPoller::STATUS_PENDING, TransactionalOutboxPoller::STATUS_RETRYING], true)
            ) {
                $rows[] = $record;
                if (count($rows) >= $limit) {
                    break;
                }
            }
        }

        return $rows;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function encodePayload(array $payload): string
    {
        try {
            return json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw DomainException::validation('Failed to encode outbox payload JSON.', [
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
