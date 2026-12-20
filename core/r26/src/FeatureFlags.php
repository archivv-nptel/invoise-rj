<?php

declare(strict_types=1);

namespace Core\R26;

class FeatureFlags
{
    public const DEFAULTS = [
        'r20_f04_enabled' => true,
        'r20_f04_r38_routing' => true,
        'r20_f04_sse_streaming' => true,
        'r20_f04_offline_fallback' => true,
        'r20_f04_webhook_callbacks' => true,
        'r20_f04_otel_spans' => true,
    ];

    /** @var array<string, bool> */
    private array $flags;

    /**
     * @param array<string, mixed> $overrides
     */
    public function __construct(array $overrides = [])
    {
        $this->flags = self::DEFAULTS;

        foreach ($overrides as $flag => $value) {
            $this->flags[(string) $flag] = $this->normalizeBool($value);
        }
    }

    public function isEnabled(string $flag): bool
    {
        return $this->flags[$flag] ?? false;
    }

    /**
     * @return array<string, bool>
     */
    public function all(): array
    {
        return $this->flags;
    }

    private function normalizeBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        if (is_int($value)) {
            return $value !== 0;
        }

        if (is_float($value)) {
            return $value !== 0.0;
        }

        if (is_string($value)) {
            $normalized = strtolower(trim($value));
            if (in_array($normalized, ['1', 'true', 'yes', 'on'], true)) {
                return true;
            }
            if (in_array($normalized, ['0', 'false', 'no', 'off', ''], true)) {
                return false;
            }
        }

        return (bool) $value;
    }
}
