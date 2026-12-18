<?php

declare(strict_types=1);

namespace Integrations\N8n;

use DateTimeImmutable;
use DateTimeZone;
use Throwable;

final class TransactionalOutboxPoller
{
    public const STATUS_PENDING = 'pending';

    public const STATUS_DELIVERED = 'delivered';

    public const STATUS_RETRYING = 'retrying';

    public const STATUS_DLQ = 'dlq';

    public const STATUS_DEGRADED = 'degraded';

    public const DEFAULT_MAX_ATTEMPTS = 5;

    public const DEFAULT_BASE_BACKOFF_MS = 250;

    public const DEFAULT_MAX_BACKOFF_MS = 30000;

    public const ENQUEUE_SLA_MS = 50.0;

    private CloudEventSigner $signer;

    private int $maxAttempts;

    private int $baseBackoffMs;

    private int $maxBackoffMs;

    public function __construct(
        CloudEventSigner $signer,
        int $maxAttempts = self::DEFAULT_MAX_ATTEMPTS,
        int $baseBackoffMs = self::DEFAULT_BASE_BACKOFF_MS,
        int $maxBackoffMs = self::DEFAULT_MAX_BACKOFF_MS
    ) {
        $this->signer = $signer;
        $this->maxAttempts = max(1, $maxAttempts);
        $this->baseBackoffMs = max(10, $baseBackoffMs);
        $this->maxBackoffMs = max($this->baseBackoffMs, $maxBackoffMs);
    }

    public function computeNextBackoffMs(int $attempt): int
    {
        $exponent = max(0, min(20, $attempt - 1));
        $backoff = $this->baseBackoffMs * (1 << $exponent);

        return min($this->maxBackoffMs, $backoff);
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function prepareOutboxRecord(
        string $recordId,
        string $tenantId,
        string $idempotencyKey,
        string $workflowKey,
        string $subject,
        array $data,
        ?string $previousChecksum = null,
        ?string $targetUrl = null
    ): array {
        $startedAt = hrtime(true);

        $envelope = $this->signer->buildEnvelope(
            eventId: $recordId,
            tenantId: $tenantId,
            subject: $subject,
            data: array_merge($data, ['workflow_key' => $workflowKey]),
            idempotencyKey: $idempotencyKey
        );

        $requestFingerprint = ChecksumChain::payloadHash([
            'workflow_key' => $workflowKey,
            'subject' => $subject,
            'target_url' => $targetUrl,
            'data' => $data,
        ]);

        $nowIso = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');

        $payload = [
            'contract_id' => CloudEventSigner::CONTRACT_ID,
            'contract_schema' => CloudEventSigner::CONTRACT_SCHEMA,
            'workflow_key' => $workflowKey,
            'subject' => $subject,
            'target_url' => $targetUrl,
            'request_fingerprint' => $requestFingerprint,
            'dedup_key' => $tenantId . ':' . $idempotencyKey,
            'cloudevent' => $envelope,
            'delivery' => [
                'attempts' => 0,
                'max_attempts' => $this->maxAttempts,
                'next_attempt_at_ms' => 0,
                'last_error' => null,
                'delivered_at' => null,
                'dlq_at' => null,
                'receipt' => null,
            ],
            'enqueued_at' => $nowIso,
            'previous_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
        ];

        $auditChecksum = ChecksumChain::compute($previousChecksum, $tenantId, $recordId, $payload);
        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'id' => $recordId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => self::STATUS_PENDING,
            'payload' => $payload,
            'audit_checksum' => $auditChecksum,
            'enqueue_latency_ms' => $elapsedMs,
            'sla_met' => $elapsedMs < self::ENQUEUE_SLA_MS,
        ];
    }

    /**
     * @param list<array<string, mixed>> $records
     * @param callable(array<string, mixed>, array<string, mixed>): array<string, mixed> $dispatcher
     * @return array<string, mixed>
     */
    public function processBatch(array $records, callable $dispatcher, ?int $nowEpochMs = null): array
    {
        $nowMs = $nowEpochMs ?? (int) floor(microtime(true) * 1000);
        $seenDedupKeys = [];

        $processed = 0;
        $delivered = 0;
        $retried = 0;
        $dlq = 0;
        $deduplicated = 0;
        $skipped = 0;
        $updatedRecords = [];

        foreach ($records as $record) {
            $status = isset($record['status']) && is_string($record['status']) ? $record['status'] : self::STATUS_PENDING;
            $payload = isset($record['payload']) && is_array($record['payload']) ? $record['payload'] : [];
            $delivery = isset($payload['delivery']) && is_array($payload['delivery']) ? $payload['delivery'] : [];

            $tenantId = isset($record['tenant_id']) && is_string($record['tenant_id']) ? $record['tenant_id'] : '';
            $idempotencyKey = isset($record['idempotency_key']) && is_string($record['idempotency_key']) ? $record['idempotency_key'] : '';
            $dedupKey = isset($payload['dedup_key']) && is_string($payload['dedup_key'])
                ? $payload['dedup_key']
                : ($tenantId . ':' . $idempotencyKey);

            if ($status === self::STATUS_DELIVERED || $status === self::STATUS_DLQ) {
                $skipped++;
                continue;
            }

            if (isset($seenDedupKeys[$dedupKey])) {
                $deduplicated++;
                continue;
            }
            $seenDedupKeys[$dedupKey] = true;

            $nextAttemptAtMs = isset($delivery['next_attempt_at_ms']) && is_int($delivery['next_attempt_at_ms'])
                ? $delivery['next_attempt_at_ms']
                : 0;
            if ($status === self::STATUS_RETRYING && $nextAttemptAtMs > $nowMs) {
                $skipped++;
                continue;
            }

            $envelope = isset($payload['cloudevent']) && is_array($payload['cloudevent']) ? $payload['cloudevent'] : [];
            if (! $this->signer->verifyEnvelope($envelope)) {
                $record = $this->transitionToDlq($record, $payload, $delivery, 'CloudEvent HMAC-SHA256 signature verification failed.');
                $updatedRecords[] = $record;
                $processed++;
                $dlq++;
                continue;
            }

            $attempts = (isset($delivery['attempts']) && is_int($delivery['attempts']) ? $delivery['attempts'] : 0) + 1;
            $maxAttempts = isset($delivery['max_attempts']) && is_int($delivery['max_attempts'])
                ? max(1, $delivery['max_attempts'])
                : $this->maxAttempts;

            $processed++;

            try {
                $dispatchResult = $dispatcher($envelope, $record);
                $ok = isset($dispatchResult['delivered']) && $dispatchResult['delivered'] === true;

                if ($ok) {
                    $nowIso = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');
                    $delivery['attempts'] = $attempts;
                    $delivery['last_error'] = null;
                    $delivery['delivered_at'] = $nowIso;
                    $delivery['receipt'] = $dispatchResult;
                    $payload['delivery'] = $delivery;

                    $record['status'] = self::STATUS_DELIVERED;
                    $record['payload'] = $payload;
                    $updatedRecords[] = $record;
                    $delivered++;
                    continue;
                }

                $errorMsg = isset($dispatchResult['error']) && is_string($dispatchResult['error'])
                    ? $dispatchResult['error']
                    : 'Workflow bridge dispatch rejected.';
                $record = $this->handleFailure($record, $payload, $delivery, $attempts, $maxAttempts, $nowMs, $errorMsg);
                $updatedRecords[] = $record;
                if ($record['status'] === self::STATUS_DLQ) {
                    $dlq++;
                } else {
                    $retried++;
                }
            } catch (Throwable $exception) {
                $record = $this->handleFailure($record, $payload, $delivery, $attempts, $maxAttempts, $nowMs, $exception->getMessage());
                $updatedRecords[] = $record;
                if ($record['status'] === self::STATUS_DLQ) {
                    $dlq++;
                } else {
                    $retried++;
                }
            }
        }

        return [
            'processed' => $processed,
            'delivered' => $delivered,
            'retried' => $retried,
            'dlq' => $dlq,
            'deduplicated' => $deduplicated,
            'skipped' => $skipped,
            'updated_records' => $updatedRecords,
        ];
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $delivery
     * @return array<string, mixed>
     */
    private function handleFailure(
        array $record,
        array $payload,
        array $delivery,
        int $attempts,
        int $maxAttempts,
        int $nowMs,
        string $errorMessage
    ): array {
        $delivery['attempts'] = $attempts;
        $delivery['last_error'] = $errorMessage;

        if ($attempts >= $maxAttempts) {
            return $this->transitionToDlq($record, $payload, $delivery, $errorMessage);
        }

        $backoffMs = $this->computeNextBackoffMs($attempts);
        $delivery['backoff_ms'] = $backoffMs;
        $delivery['next_attempt_at_ms'] = $nowMs + $backoffMs;
        $payload['delivery'] = $delivery;

        $record['status'] = self::STATUS_RETRYING;
        $record['payload'] = $payload;

        return $record;
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $delivery
     * @return array<string, mixed>
     */
    private function transitionToDlq(
        array $record,
        array $payload,
        array $delivery,
        string $reason
    ): array {
        $nowIso = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');
        $delivery['last_error'] = $reason;
        $delivery['dlq_at'] = $nowIso;
        $delivery['dlq_reason'] = $reason;
        $payload['delivery'] = $delivery;

        $record['status'] = self::STATUS_DLQ;
        $record['payload'] = $payload;

        return $record;
    }
}
