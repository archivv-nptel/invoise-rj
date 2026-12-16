<?php

declare(strict_types=1);

namespace Core\Automated;

final class TelemetryRingBuffer
{
    private int $capacity;
    private int $head = 0;
    private int $count = 0;

    /**
     * @var array<int, array{
     *     operation: string,
     *     latency_ms: float,
     *     degraded: bool,
     *     meta: array<string, mixed>,
     *     recorded_at: float
     * }>
     */
    private array $buffer = [];

    public function __construct(int $capacity = 1000)
    {
        if ($capacity < 1) {
            throw DomainException::validation('Telemetry buffer capacity must be at least 1.', [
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
        $this->buffer[$this->head] = [
            'operation' => $operation,
            'latency_ms' => max(0.0, $latencyMs),
            'degraded' => $degraded,
            'meta' => $meta,
            'recorded_at' => microtime(true),
        ];

        $this->head = ($this->head + 1) % $this->capacity;
        if ($this->count < $this->capacity) {
            $this->count++;
        }
    }

    public function percentile(float $p): float
    {
        if ($this->count === 0) {
            return 0.0;
        }

        $clamped = max(0.0, min(100.0, $p));
        $latencies = [];
        foreach ($this->orderedEntries() as $entry) {
            $latencies[] = $entry['latency_ms'];
        }

        sort($latencies, SORT_NUMERIC);
        $total = count($latencies);
        $rank = (int) ceil(($clamped / 100.0) * $total) - 1;
        $index = max(0, min($total - 1, $rank));

        return $latencies[$index];
    }

    /**
     * @return array{
     *     count: int,
     *     degraded_count: int,
     *     p50_ms: float,
     *     p95_ms: float,
     *     p99_ms: float,
     *     recent: list<array<string, mixed>>
     * }
     */
    public function snapshot(): array
    {
        $entries = $this->orderedEntries();
        $degradedCount = 0;
        foreach ($entries as $entry) {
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
            'recent' => array_slice($entries, -20),
        ];
    }

    /**
     * @return list<array{
     *     operation: string,
     *     latency_ms: float,
     *     degraded: bool,
     *     meta: array<string, mixed>,
     *     recorded_at: float
     * }>
     */
    private function orderedEntries(): array
    {
        if ($this->count === 0) {
            return [];
        }

        $ordered = [];
        if ($this->count < $this->capacity) {
            for ($i = 0; $i < $this->count; $i++) {
                $ordered[] = $this->buffer[$i];
            }

            return $ordered;
        }

        for ($i = 0; $i < $this->capacity; $i++) {
            $idx = ($this->head + $i) % $this->capacity;
            $ordered[] = $this->buffer[$idx];
        }

        return $ordered;
    }
}
