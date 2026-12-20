<?php

declare(strict_types=1);

namespace Core\Client;

use InvalidArgumentException;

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
    private ?float $openedAt = null;
    private ?float $lastProbeAt = null;
    private bool $halfOpenProbeInFlight = false;
    private int $totalSuccesses = 0;
    private int $totalFailures = 0;
    private int $totalOpens = 0;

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
            throw new InvalidArgumentException('Failure threshold must be at least 1.');
        }
        if ($openTimeoutSeconds <= 0.0) {
            throw new InvalidArgumentException('Open timeout seconds must be positive.');
        }
        if ($healthProbeIntervalSeconds <= 0.0) {
            throw new InvalidArgumentException('Health probe interval seconds must be positive.');
        }

        $this->failureThreshold = $failureThreshold;
        $this->openTimeoutSeconds = $openTimeoutSeconds;
        $this->healthProbeIntervalSeconds = $healthProbeIntervalSeconds;
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    public function getState(): string
    {
        if ($this->state === self::STATE_OPEN && $this->openedAt !== null) {
            $elapsed = $this->now() - $this->openedAt;
            if ($elapsed >= $this->openTimeoutSeconds) {
                $this->state = self::STATE_HALF_OPEN;
                $this->halfOpenProbeInFlight = false;
            }
        }

        return $this->state;
    }

    public function canAttempt(): bool
    {
        $currentState = $this->getState();

        if ($currentState === self::STATE_CLOSED) {
            return true;
        }

        if ($currentState === self::STATE_OPEN) {
            return false;
        }

        $now = $this->now();
        if (
            $this->halfOpenProbeInFlight
            && $this->lastProbeAt !== null
            && ($now - $this->lastProbeAt) < $this->healthProbeIntervalSeconds
        ) {
            return false;
        }

        $this->halfOpenProbeInFlight = true;
        $this->lastProbeAt = $now;

        return true;
    }

    public function recordSuccess(): void
    {
        $this->totalSuccesses++;
        $this->failureCount = 0;
        $this->state = self::STATE_CLOSED;
        $this->openedAt = null;
        $this->halfOpenProbeInFlight = false;
    }

    public function recordFailure(): void
    {
        $this->totalFailures++;
        $this->failureCount++;
        $this->halfOpenProbeInFlight = false;

        if ($this->state === self::STATE_HALF_OPEN || $this->failureCount >= $this->failureThreshold) {
            if ($this->state !== self::STATE_OPEN) {
                $this->totalOpens++;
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
     * @return array<string, int|float|string|null>
     */
    public function getMetrics(): array
    {
        return [
            'state' => $this->getState(),
            'failure_count' => $this->failureCount,
            'failure_threshold' => $this->failureThreshold,
            'open_timeout_seconds' => $this->openTimeoutSeconds,
            'health_probe_interval_seconds' => $this->healthProbeIntervalSeconds,
            'opened_at' => $this->openedAt,
            'last_probe_at' => $this->lastProbeAt,
            'total_successes' => $this->totalSuccesses,
            'total_failures' => $this->totalFailures,
            'total_opens' => $this->totalOpens,
        ];
    }

    public function reset(): void
    {
        $this->state = self::STATE_CLOSED;
        $this->failureCount = 0;
        $this->openedAt = null;
        $this->lastProbeAt = null;
        $this->halfOpenProbeInFlight = false;
        $this->totalSuccesses = 0;
        $this->totalFailures = 0;
        $this->totalOpens = 0;
    }

    private function now(): float
    {
        return (float) ($this->clock)();
    }
}
