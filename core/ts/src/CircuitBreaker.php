<?php

declare(strict_types=1);

namespace Core\Ts;

class CircuitBreaker
{
    public const STATE_CLOSED = 'CLOSED';
    public const STATE_OPEN = 'OPEN';
    public const STATE_HALF_OPEN = 'HALF_OPEN';

    private int $failureThreshold;
    private float $openDurationSeconds;
    private float $healthProbeIntervalSeconds;

    /** @var callable(): float */
    private $clock;

    private string $state = self::STATE_CLOSED;
    private int $failureCount = 0;
    private int $totalFailures = 0;
    private int $successCount = 0;
    private int $healthProbeCount = 0;
    private ?float $openedAt = null;
    private ?float $lastHealthProbeAt = null;

    /**
     * @param (callable(): float)|null $clock
     */
    public function __construct(
        int $failureThreshold = 5,
        float $openDurationSeconds = 30.0,
        float $healthProbeIntervalSeconds = 15.0,
        ?callable $clock = null
    ) {
        if ($failureThreshold < 1) {
            throw new \InvalidArgumentException('failureThreshold must be at least 1.');
        }
        if ($openDurationSeconds < 0.0) {
            throw new \InvalidArgumentException('openDurationSeconds must be non-negative.');
        }
        if ($healthProbeIntervalSeconds < 0.0) {
            throw new \InvalidArgumentException('healthProbeIntervalSeconds must be non-negative.');
        }

        $this->failureThreshold = $failureThreshold;
        $this->openDurationSeconds = $openDurationSeconds;
        $this->healthProbeIntervalSeconds = $healthProbeIntervalSeconds;
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    public function canAttempt(): bool
    {
        $state = $this->evaluateState();

        return $state === self::STATE_CLOSED || $state === self::STATE_HALF_OPEN;
    }

    public function shouldRunHealthProbe(): bool
    {
        $state = $this->evaluateState();
        if ($state === self::STATE_CLOSED) {
            return false;
        }

        $reference = $this->lastHealthProbeAt ?? $this->openedAt;
        if ($reference === null) {
            return true;
        }

        return ($this->now() - $reference) >= $this->healthProbeIntervalSeconds;
    }

    public function markHealthProbeAttempted(): void
    {
        $this->lastHealthProbeAt = $this->now();
        $this->healthProbeCount++;
    }

    public function recordSuccess(): void
    {
        $this->state = self::STATE_CLOSED;
        $this->failureCount = 0;
        $this->openedAt = null;
        $this->lastHealthProbeAt = null;
        $this->successCount++;
    }

    public function recordFailure(): void
    {
        $this->failureCount++;
        $this->totalFailures++;

        if ($this->state === self::STATE_HALF_OPEN || $this->failureCount >= $this->failureThreshold) {
            $this->state = self::STATE_OPEN;
            $this->openedAt = $this->now();
        }
    }

    public function getState(): string
    {
        return $this->evaluateState();
    }

    public function getFailureCount(): int
    {
        return $this->failureCount;
    }

    /**
     * @return array{
     *     state: string,
     *     failure_count: int,
     *     total_failures: int,
     *     success_count: int,
     *     failure_threshold: int,
     *     open_duration_seconds: float,
     *     health_probe_interval_seconds: float,
     *     health_probe_count: int,
     *     opened_at: float|null,
     *     last_health_probe_at: float|null
     * }
     */
    public function getMetrics(): array
    {
        return [
            'state' => $this->evaluateState(),
            'failure_count' => $this->failureCount,
            'total_failures' => $this->totalFailures,
            'success_count' => $this->successCount,
            'failure_threshold' => $this->failureThreshold,
            'open_duration_seconds' => $this->openDurationSeconds,
            'health_probe_interval_seconds' => $this->healthProbeIntervalSeconds,
            'health_probe_count' => $this->healthProbeCount,
            'opened_at' => $this->openedAt,
            'last_health_probe_at' => $this->lastHealthProbeAt,
        ];
    }

    public function reset(): void
    {
        $this->state = self::STATE_CLOSED;
        $this->failureCount = 0;
        $this->totalFailures = 0;
        $this->successCount = 0;
        $this->healthProbeCount = 0;
        $this->openedAt = null;
        $this->lastHealthProbeAt = null;
    }

    private function evaluateState(): string
    {
        if (
            $this->state === self::STATE_OPEN
            && $this->openedAt !== null
            && ($this->now() - $this->openedAt) >= $this->openDurationSeconds
        ) {
            $this->state = self::STATE_HALF_OPEN;
        }

        return $this->state;
    }

    private function now(): float
    {
        return ($this->clock)();
    }
}
