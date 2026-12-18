<?php

declare(strict_types=1);

namespace Auth\Rebac;

final class TransactionalOutbox
{
    /**
     * Entries keyed by composite key "<tenant_id>::<idempotency_key>".
     *
     * @var array<string, array{
     *     id: string,
     *     tenant_id: string,
     *     idempotency_key: string,
     *     status: string,
     *     attempts: int,
     *     event: array<string, mixed>,
     *     enqueued_at: string,
     *     replayed_at: ?string
     * }>
     */
    private array $entries = [];

    /**
     * Idempotently enqueue a CloudEvent into the transactional outbox.
     *
     * @param array<string, mixed> $cloudEvent
     * @return array<string, mixed>
     */
    public function enqueue(string $tenantId, string $idempotencyKey, array $cloudEvent): array
    {
        $compositeKey = $this->compositeKey($tenantId, $idempotencyKey);

        if (isset($this->entries[$compositeKey])) {
            return [
                'duplicate' => true,
                'entry' => $this->entries[$compositeKey],
            ];
        }

        $eventId = isset($cloudEvent['id']) && is_string($cloudEvent['id'])
            ? $cloudEvent['id']
            : hash('sha256', $compositeKey);

        $entry = [
            'id' => $eventId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => 'PENDING',
            'attempts' => 0,
            'event' => $cloudEvent,
            'enqueued_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'replayed_at' => null,
        ];

        $this->entries[$compositeKey] = $entry;

        return [
            'duplicate' => false,
            'entry' => $entry,
        ];
    }

    /**
     * Replay pending or failed outbox entries, optionally scoped to a tenant.
     *
     * @param callable(array<string, mixed>): bool $dispatcher
     * @return array<string, mixed>
     */
    public function replay(?string $tenantId, callable $dispatcher, int $limit = 50): array
    {
        $replayedIds = [];
        $failedIds = [];
        $skippedCount = 0;
        $processed = 0;

        foreach ($this->entries as $key => $entry) {
            if ($tenantId !== null && $entry['tenant_id'] !== $tenantId) {
                continue;
            }

            if ($entry['status'] === 'REPLAYED') {
                $skippedCount++;
                continue;
            }

            if ($processed >= $limit) {
                break;
            }

            $processed++;
            $this->entries[$key]['attempts']++;

            $dispatched = $dispatcher($entry['event']);
            if ($dispatched) {
                $this->entries[$key]['status'] = 'REPLAYED';
                $this->entries[$key]['replayed_at'] = gmdate('Y-m-d\TH:i:s\Z');
                $replayedIds[] = $entry['id'];
            } else {
                $this->entries[$key]['status'] = 'FAILED';
                $failedIds[] = $entry['id'];
            }
        }

        return [
            'tenant_id' => $tenantId,
            'replayed_count' => count($replayedIds),
            'failed_count' => count($failedIds),
            'skipped_count' => $skippedCount,
            'replayed_ids' => $replayedIds,
            'failed_ids' => $failedIds,
        ];
    }

    public function pendingCount(?string $tenantId = null): int
    {
        $count = 0;

        foreach ($this->entries as $entry) {
            if ($tenantId !== null && $entry['tenant_id'] !== $tenantId) {
                continue;
            }

            if ($entry['status'] !== 'REPLAYED') {
                $count++;
            }
        }

        return $count;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function all(?string $tenantId = null): array
    {
        $result = [];

        foreach ($this->entries as $entry) {
            if ($tenantId !== null && $entry['tenant_id'] !== $tenantId) {
                continue;
            }

            $result[] = $entry;
        }

        return $result;
    }

    public function clear(): void
    {
        $this->entries = [];
    }

    private function compositeKey(string $tenantId, string $idempotencyKey): string
    {
        return $tenantId . '::' . $idempotencyKey;
    }
}
