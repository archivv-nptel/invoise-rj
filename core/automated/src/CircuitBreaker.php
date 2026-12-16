<?php

declare(strict_types=1);

namespace Core\Automated;

final class CircuitBreaker
{
    private int $failureThreshold;
    private int $recoveryTimeoutSeconds;

    /** @var 'closed'|'open'|'half_open' */
    private string $state = 'closed';

    private int $failureCount = 0;
    private ?float $openedAt = null;

    public function __construct(int $failureThreshold = 5, int $recoveryTimeoutSeconds = 30)
    {
        if ($failureThreshold < 1) {
            throw DomainException::validation('Failure threshold must be at least 1.', [
                'failure_threshold' => $failureThreshold,
            ]);
        }

        if ($recoveryTimeoutSeconds < 1) {
            throw DomainException::validation('Recovery timeout must be at least 1 second.', [
                'recovery_timeout_seconds' => $recoveryTimeoutSeconds,
            ]);
        }

        $this->failureThreshold = $failureThreshold;
        $this->recoveryTimeoutSeconds = $recoveryTimeoutSeconds;
    }

    public function allowRequest(?float $now = null): bool
    {
        return $this->state($now) !== 'open';
    }

    public function recordSuccess(): void
    {
        $this->failureCount = 0;
        $this->state = 'closed';
        $this->openedAt = null;
    }

    public function recordFailure(?float $now = null): void
    {
        $timestamp = $now ?? microtime(true);
        $this->failureCount++;

        if ($this->state === 'half_open' || $this->failureCount >= $this->failureThreshold) {
            $this->state = 'open';
            $this->openedAt = $timestamp;
        }
    }

    /**
     * @return 'closed'|'open'|'half_open'
     */
    public function state(?float $now = null): string
    {
        if ($this->state === 'open' && $this->openedAt !== null) {
            $timestamp = $now ?? microtime(true);
            if (($timestamp - $this->openedAt) >= (float) $this->recoveryTimeoutSeconds) {
                $this->state = 'half_open';
            }
        }

        return $this->state;
    }

    public function failureCount(): int
    {
        return $this->failureCount;
    }
}
