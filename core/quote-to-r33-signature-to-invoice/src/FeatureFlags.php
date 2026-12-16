<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class FeatureFlags
{
    /** @var array<string, bool> */
    private const DEFAULTS = [
        'r20_f06_enabled' => true,
        'r20_f06_offline_fallback' => true,
        'r20_f06_spill_to_disk_enabled' => true,
        'r20_f06_rrf_enabled' => true,
        'r20_f06_bitmap_prefilter_enabled' => true,
    ];

    /** @var array<string, bool> */
    private array $flags;

    /**
     * @param array<string, bool> $overrides
     */
    public function __construct(array $overrides = [])
    {
        $merged = self::DEFAULTS;
        foreach ($overrides as $flag => $enabled) {
            $merged[$flag] = (bool) $enabled;
        }
        $this->flags = $merged;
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
}
