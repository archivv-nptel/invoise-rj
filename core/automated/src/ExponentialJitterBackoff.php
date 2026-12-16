<?php

declare(strict_types=1);

namespace Core\Automated;

final class ExponentialJitterBackoff
{
    private int $baseDelayMs;
    private int $maxDelayMs;
    private int $maxAttempts;

    public function __construct(int $baseDelayMs = 100, int $maxDelayMs = 10000, int $maxAttempts = 3)
    {
        if ($baseDelayMs < 1) {
            throw DomainException::validation('Base delay must be at least 1 ms.', [
                'base_delay_ms' => $baseDelayMs,
            ]);
        }

        if ($maxDelayMs < $baseDelayMs) {
            throw DomainException::validation('Max delay must be greater than or equal to base delay.', [
                'base_delay_ms' => $baseDelayMs,
                'max_delay_ms' => $maxDelayMs,
            ]);
        }

        if ($maxAttempts < 1) {
            throw DomainException::validation('Max attempts must be at least 1.', [
                'max_attempts' => $maxAttempts,
            ]);
        }

        $this->baseDelayMs = $baseDelayMs;
        $this->maxDelayMs = $maxDelayMs;
        $this->maxAttempts = $maxAttempts;
    }

    public function computeDelayMs(int $attempt, ?float $jitterUnit = null): int
    {
        if ($attempt < 1) {
            throw DomainException::validation('Attempt number must be at least 1.', [
                'attempt' => $attempt,
            ]);
        }

        $exponent = min($attempt - 1, 30);
        $rawCap = (float) $this->baseDelayMs * (float) (2 ** $exponent);
        $cap = (int) min((float) $this->maxDelayMs, $rawCap);

        $unit = $jitterUnit === null
            ? random_int(0, 1000000) / 1000000.0
            : max(0.0, min(1.0, $jitterUnit));

        $delay = (int) round((float) $cap * $unit);

        return max(1, min($this->maxDelayMs, $delay));
    }

    /**
     * @param (callable(int): float)|null $jitterGenerator
     * @return list<int>
     */
    public function scheduleDelays(int $attempts, ?callable $jitterGenerator = null): array
    {
        if ($attempts < 1) {
            return [];
        }

        $delays = [];
        for ($attempt = 1; $attempt <= $attempts; $attempt++) {
            $jitter = $jitterGenerator !== null ? $jitterGenerator($attempt) : null;
            $delays[] = $this->computeDelayMs($attempt, $jitter);
        }

        return $delays;
    }

    public function maxAttempts(): int
    {
        return $this->maxAttempts;
    }
}
