<?php

declare(strict_types=1);

namespace Core\R26;

class CircuitBreaker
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

    private int $totalFailures = 0;

    private int $totalSuccesses = 0;

    private int $stateTransitions = 0;

    private ?float $openedAt = null;

    private ?float $lastHealthProbeAt = null;

    /**
     * @param ?callable(): float $clock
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
            $elapsed = $this->now() - $this->openedAt;
            if ($elapsed >= $this->openTimeoutSeconds) {
                $this->state = self::STATE_HALF_OPEN;
                $this->stateTransitions++;
            }
        }

        return $this->state;
    }

    public function canAttempt(): bool
    {
        $currentState = $this->getState();

        return $currentState === self::STATE_CLOSED || $currentState === self::STATE_HALF_OPEN;
    }

    public function shouldRunHealthProbe(): bool
    {
        $currentState = $this->getState();
        if ($currentState === self::STATE_CLOSED) {
            return false;
        }

        if ($currentState === self::STATE_HALF_OPEN) {
            return true;
        }

        $referenceTimestamp = $this->lastHealthProbeAt ?? $this->openedAt ?? 0.0;

        return ($this->now() - $referenceTimestamp) >= $this->healthProbeIntervalSeconds;
    }

    public function markHealthProbeAttempted(): void
    {
        $this->lastHealthProbeAt = $this->now();
    }

    public function recordSuccess(): void
    {
        $this->totalSuccesses++;
        $this->failureCount = 0;

        if ($this->state !== self::STATE_CLOSED) {
            $this->state = self::STATE_CLOSED;
            $this->openedAt = null;
            $this->lastHealthProbeAt = null;
            $this->stateTransitions++;
        }
    }

    public function recordFailure(): void
    {
        $this->totalFailures++;
        $this->failureCount++;

        if ($this->state === self::STATE_HALF_OPEN || $this->failureCount >= $this->failureThreshold) {
            if ($this->state !== self::STATE_OPEN) {
                $this->stateTransitions++;
            }
            $this->state = self::STATE_OPEN;
            $this->openedAt = $this->now();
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
     *     failure_threshold: int,
     *     open_timeout_seconds: float,
     *     health_probe_interval_seconds: float,
     *     total_failures: int,
     *     total_successes: int,
     *     state_transitions: int,
     *     opened_at: ?float,
     *     last_health_probe_at: ?float
     * }
     */
    public function getMetrics(): array
    {
        return [
            'state' => $this->getState(),
            'failure_count' => $this->failureCount,
            'failure_threshold' => $this->failureThreshold,
            'open_timeout_seconds' => $this->openTimeoutSeconds,
            'health_probe_interval_seconds' => $this->healthProbeIntervalSeconds,
            'total_failures' => $this->totalFailures,
            'total_successes' => $this->totalSuccesses,
            'state_transitions' => $this->stateTransitions,
            'opened_at' => $this->openedAt,
            'last_health_probe_at' => $this->lastHealthProbeAt,
        ];
    }

    public function reset(): void
    {
        $this->state = self::STATE_CLOSED;
        $this->failureCount = 0;
        $this->totalFailures = 0;
        $this->totalSuccesses = 0;
        $this->stateTransitions = 0;
        $this->openedAt = null;
        $this->lastHealthProbeAt = null;
    }

    private function now(): float
    {
        return (float) ($this->clock)();
    }
}
