<?php

declare(strict_types=1);

namespace Auth\Rebac;

final class SlidingWindowCircuitBreaker
{
    public const STATE_CLOSED = 'CLOSED';
    public const STATE_OPEN = 'OPEN';
    public const STATE_HALF_OPEN = 'HALF_OPEN';

    private int $failureThreshold;

    private int $windowSeconds;

    private int $recoveryTimeoutSeconds;

    private int $halfOpenSuccessThreshold;

    /** @var callable(): float */
    private $clock;

    private string $state = self::STATE_CLOSED;

    /** @var list<float> */
    private array $failureTimestamps = [];

    private ?float $openedAt = null;

    private int $halfOpenSuccessCount = 0;

    /**
     * @param (callable(): float)|null $clock
     */
    public function __construct(
        int $failureThreshold = 5,
        int $windowSeconds = 30,
        int $recoveryTimeoutSeconds = 30,
        int $halfOpenSuccessThreshold = 1,
        ?callable $clock = null,
    ) {
        if ($failureThreshold < 1 || $windowSeconds < 1 || $recoveryTimeoutSeconds < 1 || $halfOpenSuccessThreshold < 1) {
            throw DomainException::validation('Invalid sliding-window circuit breaker configuration.');
        }

        $this->failureThreshold = $failureThreshold;
        $this->windowSeconds = $windowSeconds;
        $this->recoveryTimeoutSeconds = $recoveryTimeoutSeconds;
        $this->halfOpenSuccessThreshold = $halfOpenSuccessThreshold;
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    public function state(): string
    {
        $now = (float) ($this->clock)();
        $this->pruneOldFailures($now);

        if ($this->state === self::STATE_OPEN && $this->openedAt !== null) {
            if (($now - $this->openedAt) >= (float) $this->recoveryTimeoutSeconds) {
                $this->state = self::STATE_HALF_OPEN;
                $this->halfOpenSuccessCount = 0;
            }
        }

        return $this->state;
    }

    public function allowRequest(): bool
    {
        $currentState = $this->state();

        return $currentState === self::STATE_CLOSED || $currentState === self::STATE_HALF_OPEN;
    }

    public function recordSuccess(): void
    {
        $currentState = $this->state();

        if ($currentState === self::STATE_HALF_OPEN) {
            $this->halfOpenSuccessCount++;
            if ($this->halfOpenSuccessCount >= $this->halfOpenSuccessThreshold) {
                $this->state = self::STATE_CLOSED;
                $this->failureTimestamps = [];
                $this->openedAt = null;
                $this->halfOpenSuccessCount = 0;
            }
        }
    }

    public function recordFailure(): void
    {
        $now = (float) ($this->clock)();
        $currentState = $this->state();

        if ($currentState === self::STATE_HALF_OPEN) {
            $this->state = self::STATE_OPEN;
            $this->openedAt = $now;
            $this->halfOpenSuccessCount = 0;
            $this->failureTimestamps[] = $now;
            $this->pruneOldFailures($now);

            return;
        }

        $this->failureTimestamps[] = $now;
        $this->pruneOldFailures($now);

        if (count($this->failureTimestamps) >= $this->failureThreshold) {
            $this->state = self::STATE_OPEN;
            $this->openedAt = $now;
            $this->halfOpenSuccessCount = 0;
        }
    }

    public function failureCountInWindow(): int
    {
        $now = (float) ($this->clock)();
        $this->pruneOldFailures($now);

        return count($this->failureTimestamps);
    }

    public function reset(): void
    {
        $this->state = self::STATE_CLOSED;
        $this->failureTimestamps = [];
        $this->openedAt = null;
        $this->halfOpenSuccessCount = 0;
    }

    /**
     * @return array<string, mixed>
     */
    public function metrics(): array
    {
        return [
            'state' => $this->state(),
            'failure_threshold' => $this->failureThreshold,
            'window_seconds' => $this->windowSeconds,
            'recovery_timeout_seconds' => $this->recoveryTimeoutSeconds,
            'failures_in_window' => $this->failureCountInWindow(),
        ];
    }

    private function pruneOldFailures(float $now): void
    {
        $cutoff = $now - (float) $this->windowSeconds;
        $filtered = [];

        foreach ($this->failureTimestamps as $timestamp) {
            if ($timestamp > $cutoff) {
                $filtered[] = $timestamp;
            }
        }

        $this->failureTimestamps = $filtered;
    }
}
