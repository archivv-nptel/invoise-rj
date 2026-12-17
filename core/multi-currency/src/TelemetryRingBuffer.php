<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Bounded non-blocking in-memory telemetry ring buffer for OTel spans.
 */
final class TelemetryRingBuffer
{
    public const DEFAULT_CAPACITY = 1000;

    private int $capacity;

    /** @var array<int, array{
     *     name: string,
     *     correlation_id: string,
     *     tenant_id: string,
     *     duration_ms: float,
     *     status: string,
     *     attributes: array<string, mixed>,
     *     recorded_at: string
     * }> */
    private array $buffer = [];

    private int $head = 0;

    private int $count = 0;

    private int $dropped = 0;

    public function __construct(int $capacity = self::DEFAULT_CAPACITY)
    {
        if ($capacity < 1) {
            throw new DomainException(
                'Telemetry ring buffer capacity must be at least 1.',
                'INVALID_TELEMETRY_CAPACITY',
                422,
                ['capacity' => $capacity]
            );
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
        if ($this->count === $this->capacity) {
            $this->dropped++;
        } else {
            $this->count++;
        }

        $this->buffer[$this->head] = [
            'name' => $name,
            'correlation_id' => $correlationId,
            'tenant_id' => $tenantId,
            'duration_ms' => round(max(0.0, $durationMs), 3),
            'status' => $status,
            'attributes' => $attributes,
            'recorded_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];

        $this->head = ($this->head + 1) % $this->capacity;
    }

    public function capacity(): int
    {
        return $this->capacity;
    }

    public function count(): int
    {
        return $this->count;
    }

    public function droppedCount(): int
    {
        return $this->dropped;
    }

    /**
     * @return list<array{
     *     name: string,
     *     correlation_id: string,
     *     tenant_id: string,
     *     duration_ms: float,
     *     status: string,
     *     attributes: array<string, mixed>,
     *     recorded_at: string
     * }>
     */
    public function snapshot(): array
    {
        if ($this->count === 0) {
            return [];
        }

        $result = [];
        $start = $this->count === $this->capacity ? $this->head : 0;

        for ($i = 0; $i < $this->count; $i++) {
            $index = ($start + $i) % $this->capacity;
            if (isset($this->buffer[$index])) {
                $result[] = $this->buffer[$index];
            }
        }

        return $result;
    }

    public function clear(): void
    {
        $this->buffer = [];
        $this->head = 0;
        $this->count = 0;
        $this->dropped = 0;
    }
}
