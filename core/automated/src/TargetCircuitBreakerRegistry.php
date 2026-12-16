<?php

declare(strict_types=1);

namespace Core\Automated;

final class TargetCircuitBreakerRegistry
{
    private int $defaultFailureThreshold;
    private int $defaultRecoveryTimeoutSeconds;

    /** @var array<string, CircuitBreaker> */
    private array $breakers = [];

    public function __construct(int $defaultFailureThreshold = 5, int $defaultRecoveryTimeoutSeconds = 30)
    {
        if ($defaultFailureThreshold < 1) {
            throw DomainException::validation('Default failure threshold must be at least 1.', [
                'default_failure_threshold' => $defaultFailureThreshold,
            ]);
        }

        if ($defaultRecoveryTimeoutSeconds < 1) {
            throw DomainException::validation('Default recovery timeout must be at least 1 second.', [
                'default_recovery_timeout_seconds' => $defaultRecoveryTimeoutSeconds,
            ]);
        }

        $this->defaultFailureThreshold = $defaultFailureThreshold;
        $this->defaultRecoveryTimeoutSeconds = $defaultRecoveryTimeoutSeconds;
    }

    public function forTarget(string $target): CircuitBreaker
    {
        $normalized = $this->normalizeTarget($target);
        if (!isset($this->breakers[$normalized])) {
            $this->breakers[$normalized] = new CircuitBreaker(
                $this->defaultFailureThreshold,
                $this->defaultRecoveryTimeoutSeconds,
            );
        }

        return $this->breakers[$normalized];
    }

    public function allowRequest(string $target, ?float $now = null): bool
    {
        return $this->forTarget($target)->allowRequest($now);
    }

    public function recordSuccess(string $target): void
    {
        $this->forTarget($target)->recordSuccess();
    }

    public function recordFailure(string $target, ?float $now = null): void
    {
        $this->forTarget($target)->recordFailure($now);
    }

    /**
     * @return array<string, array{state: string, failure_count: int}>
     */
    public function snapshot(?float $now = null): array
    {
        $result = [];
        foreach ($this->breakers as $target => $breaker) {
            $result[$target] = [
                'state' => $breaker->state($now),
                'failure_count' => $breaker->failureCount(),
            ];
        }

        return $result;
    }

    private function normalizeTarget(string $target): string
    {
        $normalized = strtolower(trim($target));
        if ($normalized === '') {
            throw DomainException::validation('Target name must not be empty.');
        }

        return $normalized;
    }
}
