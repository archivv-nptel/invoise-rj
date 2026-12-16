<?php

declare(strict_types=1);

namespace Core\Ts;

/**
 * [SES-3] Static local feature-flag defaults (R16 compatible) with runtime overrides.
 */
class FeatureFlags
{
    /** @var array<string, bool> */
    public const DEFAULTS = [
        'r20_f01_enabled' => true,
        'r20_f01_sse_streaming' => true,
        'r20_f01_sidecar_mtls' => true,
        'r20_f01_offline_fallback' => true,
        'r20_f01_strict_rebac' => true,
        'r20_f01_otel_spans' => true,
    ];

    /** @var array<string, bool> */
    private array $flags;

    /**
     * @param array<string, bool> $overrides
     */
    public function __construct(array $overrides = [])
    {
        $this->flags = self::DEFAULTS;
        foreach ($overrides as $key => $value) {
            $this->flags[$key] = $value;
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
