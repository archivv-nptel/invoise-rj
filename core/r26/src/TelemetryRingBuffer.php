<?php

declare(strict_types=1);

namespace Core\R26;

class TelemetryRingBuffer
{
    public const DEFAULT_CAPACITY = 1000;

    private int $capacity;

    /** @var array<int, array<string, mixed>> */
    private array $buffer = [];

    private int $writeIndex = 0;

    private int $size = 0;

    private int $dropped = 0;

    public function __construct(int $capacity = self::DEFAULT_CAPACITY)
    {
        if ($capacity < 1) {
            throw new \InvalidArgumentException('Telemetry ring buffer capacity must be at least 1.');
        }

        $this->capacity = $capacity;
    }

    /**
     * @param array<string, mixed> $attributes
     */
    public function recordSpan(
        string $name,
        string $correlationId,
        string $tenantId,
        float $durationMs,
        string $status = 'OK',
        array $attributes = []
    ): void {
        $span = [
            'name' => $name,
            'correlation_id' => $correlationId,
            'tenant_id' => $tenantId,
            'duration_ms' => round(max(0.0, $durationMs), 3),
            'status' => $status,
            'attributes' => $attributes,
            'recorded_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];

        $this->buffer[$this->writeIndex] = $span;
        $this->writeIndex = ($this->writeIndex + 1) % $this->capacity;

        if ($this->size < $this->capacity) {
            $this->size++;
        } else {
            $this->dropped++;
        }
    }

    public function capacity(): int
    {
        return $this->capacity;
    }

    public function count(): int
    {
        return $this->size;
    }

    public function droppedCount(): int
    {
        return $this->dropped;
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
        $startIndex = $this->size < $this->capacity ? 0 : $this->writeIndex;

        for ($offset = 0; $offset < $this->size; $offset++) {
            $index = ($startIndex + $offset) % $this->capacity;
            if (isset($this->buffer[$index])) {
                $result[] = $this->buffer[$index];
            }
        }

        return $result;
    }

    public function clear(): void
    {
        $this->buffer = [];
        $this->writeIndex = 0;
        $this->size = 0;
        $this->dropped = 0;
    }
}
