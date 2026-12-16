<?php

declare(strict_types=1);

namespace Core\Automated;

final class FeatureFlags
{
    /** @var array<string, bool> */
    private const DEFAULTS = [
        'r20_f07_enabled' => true,
        'r20_f07_offline_fallback' => true,
        'r20_f07_auto_reconcile' => true,
        'r20_f07_dlq_enabled' => true,
        'r20_f07_per_target_cb' => true,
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
            $this->flags[$flag] = (bool) $value;
        }
    }

    public function isEnabled(string $flag, bool $default = false): bool
    {
        return $this->flags[$flag] ?? $default;
    }

    /**
     * @return array<string, bool>
     */
    public function all(): array
    {
        return $this->flags;
    }
}
