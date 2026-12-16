<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class TelemetryRingBuffer
{
    private int $capacity;

    /**
     * @var list<array{operation: string, latency_ms: float, degraded: bool, meta: array<string, mixed>, recorded_at: float}>
     */
    private array $entries = [];

    private int $head = 0;
    private int $count = 0;

    public function __construct(int $capacity = 256)
    {
        if ($capacity < 1) {
            throw DomainException::validation('Telemetry ring buffer capacity must be >= 1.', [
                'capacity' => $capacity,
            ]);
        }

        $this->capacity = $capacity;
    }

    /**
     * @param array<string, mixed> $meta
     */
    public function record(string $operation, float $latencyMs, bool $degraded = false, array $meta = []): void
    {
        $entry = [
            'operation' => $operation,
            'latency_ms' => max(0.0, $latencyMs),
            'degraded' => $degraded,
            'meta' => $meta,
            'recorded_at' => microtime(true),
        ];

        if ($this->count < $this->capacity) {
            $this->entries[] = $entry;
            $this->count++;

            return;
        }

        $this->entries[$this->head] = $entry;
        $this->head = ($this->head + 1) % $this->capacity;
    }

    public function percentile(float $p): float
    {
        if ($this->count === 0) {
            return 0.0;
        }

        $latencies = [];
        foreach ($this->entries as $entry) {
            $latencies[] = $entry['latency_ms'];
        }
        sort($latencies, SORT_NUMERIC);

        $n = count($latencies);
        if ($p <= 0.0) {
            return round($latencies[0], 3);
        }
        if ($p >= 100.0) {
            return round($latencies[$n - 1], 3);
        }

        $rank = (int) ceil(($p / 100.0) * $n) - 1;
        $index = max(0, min($n - 1, $rank));

        return round($latencies[$index], 3);
    }

    /**
     * @return array{
     *     count: int,
     *     degraded_count: int,
     *     p50_ms: float,
     *     p95_ms: float,
     *     p99_ms: float,
     *     recent: list<array{operation: string, latency_ms: float, degraded: bool, meta: array<string, mixed>, recorded_at: float}>
     * }
     */
    public function snapshot(): array
    {
        if ($this->count < $this->capacity) {
            $ordered = $this->entries;
        } else {
            $tail = array_slice($this->entries, $this->head);
            $wrap = array_slice($this->entries, 0, $this->head);
            $ordered = array_merge($tail, $wrap);
        }

        $degradedCount = 0;
        foreach ($ordered as $entry) {
            if ($entry['degraded']) {
                $degradedCount++;
            }
        }

        return [
            'count' => $this->count,
            'degraded_count' => $degradedCount,
            'p50_ms' => $this->percentile(50.0),
            'p95_ms' => $this->percentile(95.0),
            'p99_ms' => $this->percentile(99.0),
            'recent' => $ordered,
        ];
    }
}
