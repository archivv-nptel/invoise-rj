<?php

declare(strict_types=1);

namespace Core\Client;

use InvalidArgumentException;

final class TelemetryRingBuffer
{
    private int $capacity;
    /** @var list<array<string, mixed>> */
    private array $buffer = [];
    private int $droppedCount = 0;

    public function __construct(int $capacity = 256)
    {
        if ($capacity < 1) {
            throw new InvalidArgumentException('Telemetry ring buffer capacity must be at least 1.');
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
        if (count($this->buffer) >= $this->capacity) {
            array_shift($this->buffer);
            $this->droppedCount++;
        }

        $this->buffer[] = [
            'name' => $name,
            'correlation_id' => $correlationId,
            'tenant_id' => $tenantId,
            'duration_ms' => round(max(0.0, $durationMs), 3),
            'status' => $status,
            'attributes' => $attributes,
            'recorded_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    public function capacity(): int
    {
        return $this->capacity;
    }

    public function count(): int
    {
        return count($this->buffer);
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
        return $this->buffer;
    }

    public function clear(): void
    {
        $this->buffer = [];
        $this->droppedCount = 0;
    }
}
