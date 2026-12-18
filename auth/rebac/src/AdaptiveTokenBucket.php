<?php

declare(strict_types=1);

namespace Auth\Rebac;

final class AdaptiveTokenBucket
{
    private int $baseCapacity;

    private float $baseRefillRatePerSecond;

    private int $minCapacity;

    private int $maxCapacity;

    /** @var callable(): float */
    private $clock;

    /**
     * @var array<string, array{tokens: float, capacity: int, refill_rate: float, last_refill: float}>
     */
    private array $buckets = [];

    /**
     * @param (callable(): float)|null $clock
     */
    public function __construct(
        int $capacity = 100,
        float $refillRatePerSecond = 20.0,
        int $minCapacity = 10,
        int $maxCapacity = 250,
        ?callable $clock = null,
    ) {
        if ($capacity < 1 || $minCapacity < 1 || $maxCapacity < $minCapacity || $refillRatePerSecond <= 0.0) {
            throw DomainException::validation('Invalid adaptive token bucket configuration.');
        }

        $this->baseCapacity = max($minCapacity, min($maxCapacity, $capacity));
        $this->baseRefillRatePerSecond = $refillRatePerSecond;
        $this->minCapacity = $minCapacity;
        $this->maxCapacity = $maxCapacity;
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    public function consume(string $key, float $tokens = 1.0): bool
    {
        if ($tokens <= 0.0) {
            return true;
        }

        $this->refill($key);

        if ($this->buckets[$key]['tokens'] < $tokens) {
            return false;
        }

        $this->buckets[$key]['tokens'] -= $tokens;

        return true;
    }

    /**
     * Adjust bucket capacity and refill rate using AIMD based on error rate and latency.
     */
    public function adapt(string $key, float $errorRate, float $latencyMs): void
    {
        $this->refill($key);

        $bucket = $this->buckets[$key];

        if ($errorRate >= 0.05 || $latencyMs >= 250.0) {
            $newCapacity = max($this->minCapacity, (int) floor($bucket['capacity'] * 0.7));
            $newRate = max(1.0, $bucket['refill_rate'] * 0.75);
        } else {
            $newCapacity = min($this->maxCapacity, $bucket['capacity'] + 2);
            $newRate = min($this->baseRefillRatePerSecond * 1.5, $bucket['refill_rate'] + 1.0);
        }

        $bucket['capacity'] = $newCapacity;
        $bucket['refill_rate'] = $newRate;
        $bucket['tokens'] = min($bucket['tokens'], (float) $newCapacity);

        $this->buckets[$key] = $bucket;
    }

    public function availableTokens(string $key): float
    {
        $this->refill($key);

        return $this->buckets[$key]['tokens'];
    }

    public function effectiveCapacity(string $key): int
    {
        $this->refill($key);

        return $this->buckets[$key]['capacity'];
    }

    public function reset(?string $key = null): void
    {
        if ($key === null) {
            $this->buckets = [];

            return;
        }

        unset($this->buckets[$key]);
    }

    private function refill(string $key): void
    {
        $now = (float) ($this->clock)();

        if (!isset($this->buckets[$key])) {
            $this->buckets[$key] = [
                'tokens' => (float) $this->baseCapacity,
                'capacity' => $this->baseCapacity,
                'refill_rate' => $this->baseRefillRatePerSecond,
                'last_refill' => $now,
            ];

            return;
        }

        $elapsed = max(0.0, $now - $this->buckets[$key]['last_refill']);
        $added = $elapsed * $this->buckets[$key]['refill_rate'];
        $capacity = (float) $this->buckets[$key]['capacity'];

        $this->buckets[$key]['tokens'] = min($capacity, $this->buckets[$key]['tokens'] + $added);
        $this->buckets[$key]['last_refill'] = $now;
    }
}
