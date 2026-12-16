<?php

declare(strict_types=1);

namespace Core\Automated;

final class DurableReconciliationQueue
{
    private ExponentialJitterBackoff $backoff;
    private bool $dlqEnabled;
    private int $sequence = 0;
    private int $completedCount = 0;
    private int $deadLetteredCount = 0;

    /**
     * @var array<string, array{
     *     job_id: string,
     *     tenant_id: string,
     *     idempotency_key: string,
     *     target: string,
     *     payload: array<string, mixed>,
     *     status: string,
     *     attempts: int,
     *     scheduled_at: float,
     *     last_error: ?string,
     *     completed_at: ?float
     * }>
     */
    private array $jobs = [];

    /** @var array<string, string> */
    private array $dedupIndex = [];

    /** @var array<string, bool> */
    private array $pendingJobIds = [];

    /** @var list<array<string, mixed>> */
    private array $dlq = [];

    public function __construct(?ExponentialJitterBackoff $backoff = null, bool $dlqEnabled = true)
    {
        $this->backoff = $backoff ?? new ExponentialJitterBackoff();
        $this->dlqEnabled = $dlqEnabled;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{job_id: string, deduplicated: bool, status: string, scheduled_at: float}
     */
    public function enqueue(
        string $tenantId,
        string $idempotencyKey,
        string $target,
        array $payload,
        ?float $scheduledAt = null,
    ): array {
        $dedupKey = $tenantId . "\0" . $idempotencyKey;
        if (isset($this->dedupIndex[$dedupKey])) {
            $existingId = $this->dedupIndex[$dedupKey];
            $existing = $this->jobs[$existingId];

            return [
                'job_id' => $existing['job_id'],
                'deduplicated' => true,
                'status' => $existing['status'],
                'scheduled_at' => $existing['scheduled_at'],
            ];
        }

        $dueAt = $scheduledAt ?? microtime(true);
        $this->sequence++;
        $jobId = 'job_' . substr(hash('sha256', $dedupKey . '|' . (string) $this->sequence), 0, 24);

        $this->jobs[$jobId] = [
            'job_id' => $jobId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'target' => $target,
            'payload' => $payload,
            'status' => 'pending',
            'attempts' => 0,
            'scheduled_at' => $dueAt,
            'last_error' => null,
            'completed_at' => null,
        ];
        $this->dedupIndex[$dedupKey] = $jobId;
        $this->pendingJobIds[$jobId] = true;

        return [
            'job_id' => $jobId,
            'deduplicated' => false,
            'status' => 'pending',
            'scheduled_at' => $dueAt,
        ];
    }

    /**
     * @param (callable(array<string, mixed>): mixed)|null $handler
     * @return array{
     *     dispatched: int,
     *     failed: int,
     *     dead_lettered: int,
     *     max_lag_ms: float,
     *     results: list<array<string, mixed>>
     * }
     */
    public function dispatchDue(?float $now = null, int $batchLimit = 1000, ?callable $handler = null): array
    {
        $timestamp = $now ?? microtime(true);
        $dispatched = 0;
        $failed = 0;
        $deadLettered = 0;
        $maxLagMs = 0.0;
        $results = [];

        if ($batchLimit < 1) {
            return [
                'dispatched' => 0,
                'failed' => 0,
                'dead_lettered' => 0,
                'max_lag_ms' => 0.0,
                'results' => [],
            ];
        }

        $dueJobIds = [];
        foreach ($this->pendingJobIds as $jobId => $_) {
            if ($this->jobs[$jobId]['scheduled_at'] <= $timestamp) {
                $dueJobIds[] = $jobId;
                if (count($dueJobIds) >= $batchLimit) {
                    break;
                }
            }
        }

        foreach ($dueJobIds as $jobId) {
            $job = $this->jobs[$jobId];
            $lagMs = max(0.0, ($timestamp - $job['scheduled_at']) * 1000.0);
            if ($lagMs > $maxLagMs) {
                $maxLagMs = $lagMs;
            }

            $job['attempts']++;

            try {
                $output = $handler !== null ? $handler($job) : null;
                $job['status'] = 'completed';
                $job['completed_at'] = $timestamp;
                $this->jobs[$jobId] = $job;
                unset($this->pendingJobIds[$jobId]);

                $this->completedCount++;
                $dispatched++;
                $results[] = [
                    'job_id' => $jobId,
                    'status' => 'completed',
                    'attempts' => $job['attempts'],
                    'lag_ms' => $lagMs,
                    'output' => $output,
                ];
            } catch (\Throwable $e) {
                $job['last_error'] = $e->getMessage();
                $failed++;

                if ($job['attempts'] >= $this->backoff->maxAttempts()) {
                    $job['status'] = 'dead_lettered';
                    $this->jobs[$jobId] = $job;
                    unset($this->pendingJobIds[$jobId]);

                    $this->deadLetteredCount++;
                    $deadLettered++;

                    if ($this->dlqEnabled) {
                        $this->dlq[] = [
                            'job_id' => $jobId,
                            'tenant_id' => $job['tenant_id'],
                            'idempotency_key' => $job['idempotency_key'],
                            'target' => $job['target'],
                            'payload' => $job['payload'],
                            'attempts' => $job['attempts'],
                            'error' => $e->getMessage(),
                            'dead_lettered_at' => $timestamp,
                        ];
                    }

                    $results[] = [
                        'job_id' => $jobId,
                        'status' => 'dead_lettered',
                        'attempts' => $job['attempts'],
                        'lag_ms' => $lagMs,
                        'error' => $e->getMessage(),
                    ];
                } else {
                    $delayMs = $this->backoff->computeDelayMs($job['attempts']);
                    $nextScheduledAt = $timestamp + ($delayMs / 1000.0);
                    $job['scheduled_at'] = $nextScheduledAt;
                    $job['status'] = 'pending';
                    $this->jobs[$jobId] = $job;

                    $results[] = [
                        'job_id' => $jobId,
                        'status' => 'retry_scheduled',
                        'attempts' => $job['attempts'],
                        'lag_ms' => $lagMs,
                        'next_scheduled_at' => $nextScheduledAt,
                        'error' => $e->getMessage(),
                    ];
                }
            }
        }

        return [
            'dispatched' => $dispatched,
            'failed' => $failed,
            'dead_lettered' => $deadLettered,
            'max_lag_ms' => $maxLagMs,
            'results' => $results,
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function deadLetterQueue(): array
    {
        return $this->dlq;
    }

    /**
     * @return array{pending: int, completed: int, dead_lettered: int, total_unique_keys: int}
     */
    public function stats(): array
    {
        return [
            'pending' => count($this->pendingJobIds),
            'completed' => $this->completedCount,
            'dead_lettered' => $this->deadLetteredCount,
            'total_unique_keys' => count($this->dedupIndex),
        ];
    }
}
