<?php

declare(strict_types=1);

namespace Core\Recurring;

final class CircuitBreaker
{
    public const STATE_CLOSED = 'CLOSED';
    public const STATE_OPEN = 'OPEN';
    public const STATE_HALF_OPEN = 'HALF_OPEN';

    private int $failureThreshold;

    private float $openTimeoutSeconds;

    private float $healthProbeIntervalSeconds;

    /** @var callable(): float */
    private $clock;

    private string $state = self::STATE_CLOSED;

    private int $failureCount = 0;

    private int $successCount = 0;

    private ?float $openedAt = null;

    private ?float $lastHealthProbeAt = null;

    /**
     * @param (callable(): float)|null $clock
     */
    public function __construct(
        int $failureThreshold = 5,
        float $openTimeoutSeconds = 30.0,
        float $healthProbeIntervalSeconds = 15.0,
        ?callable $clock = null
    ) {
        $this->failureThreshold = max(1, $failureThreshold);
        $this->openTimeoutSeconds = max(0.0, $openTimeoutSeconds);
        $this->healthProbeIntervalSeconds = max(0.0, $healthProbeIntervalSeconds);
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    public function getState(): string
    {
        if ($this->state === self::STATE_OPEN && $this->openedAt !== null) {
            $elapsed = ($this->clock)() - $this->openedAt;
            if ($elapsed >= $this->openTimeoutSeconds) {
                $this->state = self::STATE_HALF_OPEN;
            }
        }

        return $this->state;
    }

    public function canAttempt(): bool
    {
        return $this->getState() !== self::STATE_OPEN;
    }

    public function shouldRunHealthProbe(): bool
    {
        if ($this->state !== self::STATE_OPEN || $this->openedAt === null) {
            return false;
        }

        $now = ($this->clock)();
        if ($this->lastHealthProbeAt === null) {
            return ($now - $this->openedAt) >= $this->healthProbeIntervalSeconds;
        }

        return ($now - $this->lastHealthProbeAt) >= $this->healthProbeIntervalSeconds;
    }

    public function markHealthProbeAttempted(): void
    {
        $this->lastHealthProbeAt = ($this->clock)();
    }

    public function recordSuccess(): void
    {
        $this->successCount++;
        $this->failureCount = 0;
        $this->state = self::STATE_CLOSED;
        $this->openedAt = null;
        $this->lastHealthProbeAt = null;
    }

    public function recordFailure(): void
    {
        $now = ($this->clock)();
        $this->failureCount++;

        if ($this->state === self::STATE_OPEN) {
            return;
        }

        if ($this->state === self::STATE_HALF_OPEN) {
            $this->state = self::STATE_OPEN;
            $this->openedAt = $now;
            $this->lastHealthProbeAt = null;

            return;
        }

        if ($this->failureCount >= $this->failureThreshold) {
            $this->state = self::STATE_OPEN;
            $this->openedAt = $now;
            $this->lastHealthProbeAt = null;
        }
    }

    public function getFailureCount(): int
    {
        return $this->failureCount;
    }

    /**
     * @return array{
     *     state: string,
     *     failure_count: int,
     *     success_count: int,
     *     failure_threshold: int,
     *     open_timeout_seconds: float,
     *     health_probe_interval_seconds: float,
     *     opened_at: ?float,
     *     last_health_probe_at: ?float
     * }
     */
    public function getMetrics(): array
    {
        return [
            'state' => $this->getState(),
            'failure_count' => $this->failureCount,
            'success_count' => $this->successCount,
            'failure_threshold' => $this->failureThreshold,
            'open_timeout_seconds' => $this->openTimeoutSeconds,
            'health_probe_interval_seconds' => $this->healthProbeIntervalSeconds,
            'opened_at' => $this->openedAt,
            'last_health_probe_at' => $this->lastHealthProbeAt,
        ];
    }

    public function reset(): void
    {
        $this->state = self::STATE_CLOSED;
        $this->failureCount = 0;
        $this->successCount = 0;
        $this->openedAt = null;
        $this->lastHealthProbeAt = null;
    }
}
