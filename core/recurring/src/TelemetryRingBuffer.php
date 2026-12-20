<?php

declare(strict_types=1);

namespace Core\Recurring;

final class TelemetryRingBuffer
{
    public const DEFAULT_CAPACITY = 1000;

    private int $capacity;

    /** @var list<array<string, mixed>> */
    private array $spans = [];

    private int $droppedCount = 0;

    public function __construct(int $capacity = self::DEFAULT_CAPACITY)
    {
        $this->capacity = max(1, $capacity);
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
        if (count($this->spans) >= $this->capacity) {
            array_shift($this->spans);
            $this->droppedCount++;
        }

        $this->spans[] = [
            'name' => $name,
            'correlation_id' => $correlationId,
            'tenant_id' => $tenantId,
            'duration_ms' => round(max(0.0, $durationMs), 4),
            'status' => $status,
            'attributes' => $attributes,
            'recorded_at' => gmdate('c'),
        ];
    }

    public function capacity(): int
    {
        return $this->capacity;
    }

    public function count(): int
    {
        return count($this->spans);
    }

    public function droppedCount(): int
    {
        return $this->droppedCount;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function snapshot(): array
    {
        return $this->spans;
    }

    public function clear(): void
    {
        $this->spans = [];
        $this->droppedCount = 0;
    }
}
