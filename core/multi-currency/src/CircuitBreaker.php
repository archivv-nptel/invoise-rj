<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Resilience circuit breaker with deterministic health-probe gating and injectable clock.
 */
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

    private int $totalFailures = 0;

    private int $totalSuccesses = 0;

    private int $healthProbeCount = 0;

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
        if ($failureThreshold < 1) {
            throw new DomainException(
                'Circuit breaker failure threshold must be at least 1.',
                'INVALID_CIRCUIT_BREAKER_CONFIG',
                422
            );
        }

        $this->failureThreshold = $failureThreshold;
        $this->openTimeoutSeconds = max(0.0, $openTimeoutSeconds);
        $this->healthProbeIntervalSeconds = max(0.0, $healthProbeIntervalSeconds);
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    public function getState(): string
    {
        $this->refreshState();

        return $this->state;
    }

    public function canAttempt(): bool
    {
        $this->refreshState();

        return $this->state !== self::STATE_OPEN;
    }

    public function shouldRunHealthProbe(): bool
    {
        $this->refreshState();

        if ($this->state !== self::STATE_OPEN || $this->openedAt === null) {
            return false;
        }

        $now = ($this->clock)();
        $reference = $this->lastHealthProbeAt ?? $this->openedAt;

        return ($now - $reference) >= $this->healthProbeIntervalSeconds;
    }

    public function markHealthProbeAttempted(): void
    {
        $this->lastHealthProbeAt = ($this->clock)();
        $this->healthProbeCount++;
    }

    public function recordSuccess(): void
    {
        $this->state = self::STATE_CLOSED;
        $this->failureCount = 0;
        $this->openedAt = null;
        $this->lastHealthProbeAt = null;
        $this->totalSuccesses++;
    }

    public function recordFailure(): void
    {
        $this->failureCount++;
        $this->totalFailures++;

        if ($this->state === self::STATE_HALF_OPEN || $this->failureCount >= $this->failureThreshold) {
            $wasOpen = $this->state === self::STATE_OPEN;
            $this->state = self::STATE_OPEN;
            if (!$wasOpen || $this->openedAt === null) {
                $this->openedAt = ($this->clock)();
                $this->lastHealthProbeAt = null;
            }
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
     *     health_probe_count: int,
     *     opened_at: ?float,
     *     last_health_probe_at: ?float
     * }
     */
    public function getMetrics(): array
    {
        $this->refreshState();

        return [
            'state' => $this->state,
            'failure_count' => $this->failureCount,
            'failure_threshold' => $this->failureThreshold,
            'open_timeout_seconds' => $this->openTimeoutSeconds,
            'health_probe_interval_seconds' => $this->healthProbeIntervalSeconds,
            'total_failures' => $this->totalFailures,
            'total_successes' => $this->totalSuccesses,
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
        $this->totalSuccesses = 0;
        $this->healthProbeCount = 0;
        $this->openedAt = null;
        $this->lastHealthProbeAt = null;
    }

    private function refreshState(): void
    {
        if ($this->state === self::STATE_OPEN && $this->openedAt !== null) {
            $elapsed = ($this->clock)() - $this->openedAt;
            if ($elapsed >= $this->openTimeoutSeconds) {
                $this->state = self::STATE_HALF_OPEN;
            }
        }
    }
}
