<?php

declare(strict_types=1);

namespace Core\Recurring;

final class FeatureFlags
{
    /** @var array<string, bool> */
    public const DEFAULTS = [
        'r20_f03_enabled' => true,
        'r20_f03_sse_streaming' => true,
        'r20_f03_ws_binary_frames' => true,
        'r20_f03_offline_fallback' => true,
        'r20_f03_otel_spans' => true,
        'r20_f03_snapshot_compaction' => true,
        'r20_f03_dunning_automation' => true,
    ];

    /** @var array<string, bool> */
    private array $flags;

    /**
     * @param array<string, bool> $overrides
     */
    public function __construct(array $overrides = [])
    {
        $this->flags = self::DEFAULTS;
        foreach ($overrides as $flag => $enabled) {
            if (array_key_exists($flag, self::DEFAULTS)) {
                $this->flags[$flag] = (bool) $enabled;
            }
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
}
