<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Deterministic feature flag registry for Feature R20-F02.
 */
final class FeatureFlags
{
    /** @var array<string, bool> */
    public const DEFAULTS = [
        'r20_f02_enabled' => true,
        'r20_f02_sse_streaming' => true,
        'r20_f02_grpc_bidi_stream' => true,
        'r20_f02_offline_fallback' => true,
        'r20_f02_otel_spans' => true,
        'r20_f02_adaptive_backpressure' => true,
        'r20_f02_deterministic_cache' => true,
        'r20_f02_peppol_e002_validation' => true,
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
            $this->flags[$flag] = (bool) $enabled;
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
