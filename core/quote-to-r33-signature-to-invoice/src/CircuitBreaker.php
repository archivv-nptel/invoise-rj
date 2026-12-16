<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class CircuitBreaker
{
    private int $failureThreshold;
    private int $recoveryWindowSeconds;
    private int $failures = 0;

    /** @var 'closed'|'open'|'half_open' */
    private string $currentState = 'closed';

    private ?int $openedAt = null;

    public function __construct(int $failureThreshold = 5, int $recoveryWindowSeconds = 30)
    {
        if ($failureThreshold < 1) {
            throw DomainException::validation('Circuit breaker failure threshold must be >= 1.', [
                'failure_threshold' => $failureThreshold,
            ]);
        }

        if ($recoveryWindowSeconds < 1) {
            throw DomainException::validation('Circuit breaker recovery window must be >= 1 second.', [
                'recovery_window_seconds' => $recoveryWindowSeconds,
            ]);
        }

        $this->failureThreshold = $failureThreshold;
        $this->recoveryWindowSeconds = $recoveryWindowSeconds;
    }

    public function allowRequest(?int $now = null): bool
    {
        $effectiveState = $this->state($now);
        if ($effectiveState === 'half_open') {
            $this->currentState = 'half_open';

            return true;
        }

        return $effectiveState === 'closed';
    }

    public function recordSuccess(): void
    {
        $this->failures = 0;
        $this->currentState = 'closed';
        $this->openedAt = null;
    }

    public function recordFailure(?int $now = null): void
    {
        $timestamp = $now ?? time();
        $this->failures++;

        if ($this->currentState === 'half_open' || $this->failures >= $this->failureThreshold) {
            $this->currentState = 'open';
            $this->openedAt = $timestamp;
        }
    }

    /**
     * @return 'closed'|'open'|'half_open'
     */
    public function state(?int $now = null): string
    {
        if ($this->currentState === 'open' && $this->openedAt !== null) {
            $timestamp = $now ?? time();
            if (($timestamp - $this->openedAt) >= $this->recoveryWindowSeconds) {
                return 'half_open';
            }
        }

        return $this->currentState;
    }

    public function failureCount(): int
    {
        return $this->failures;
    }

    public function reset(): void
    {
        $this->failures = 0;
        $this->currentState = 'closed';
        $this->openedAt = null;
    }
}
