<?php

declare(strict_types=1);

namespace Core\Ts;

class TelemetryRingBuffer
{
    public const DEFAULT_CAPACITY = 1000;

    private int $capacity;

    /** @var array<int, array<string, mixed>> */
    private array $buffer = [];

    private int $head = 0;
    private int $size = 0;
    private int $dropped = 0;
    private int $totalRecorded = 0;

    public function __construct(int $capacity = self::DEFAULT_CAPACITY)
    {
        if ($capacity < 1) {
            throw new \InvalidArgumentException('TelemetryRingBuffer capacity must be at least 1.');
        }

        $this->capacity = $capacity;
    }

    /**
     * @param array<string, mixed> $attributes
     * @return array{
     *     trace_id: string,
     *     span_id: string,
     *     name: string,
     *     correlation_id: string,
     *     tenant_id: string,
     *     duration_ms: float,
     *     status: string,
     *     recorded_at: string,
     *     attributes: array<string, mixed>
     * }
     */
    public function recordSpan(
        string $name,
        string $correlationId,
        string $tenantId,
        float $durationMs,
        string $status = 'OK',
        array $attributes = []
    ): array {
        $this->totalRecorded++;
        $normalizedDuration = round(max(0.0, $durationMs), 4);
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);

        $span = [
            'trace_id' => substr(hash('sha256', $correlationId), 0, 32),
            'span_id' => substr(hash('sha256', $correlationId . ':' . $name . ':' . (string) $this->totalRecorded), 0, 16),
            'name' => $name,
            'correlation_id' => $correlationId,
            'tenant_id' => $tenantId,
            'duration_ms' => $normalizedDuration,
            'status' => $status,
            'recorded_at' => $now,
            'attributes' => $attributes,
        ];

        if ($this->size === $this->capacity) {
            $this->dropped++;
        } else {
            $this->size++;
        }

        $this->buffer[$this->head] = $span;
        $this->head = ($this->head + 1) % $this->capacity;

        return $span;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function snapshot(): array
    {
        if ($this->size === 0) {
            return [];
        }

        $result = [];
        $start = ($this->size < $this->capacity) ? 0 : $this->head;
        for ($i = 0; $i < $this->size; $i++) {
            $index = ($start + $i) % $this->capacity;
            $result[] = $this->buffer[$index];
        }

        return $result;
    }

    public function count(): int
    {
        return $this->size;
    }

    public function droppedCount(): int
    {
        return $this->dropped;
    }

    public function capacity(): int
    {
        return $this->capacity;
    }

    public function clear(): void
    {
        $this->buffer = [];
        $this->head = 0;
        $this->size = 0;
        $this->dropped = 0;
        $this->totalRecorded = 0;
    }
}
