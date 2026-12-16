<?php

declare(strict_types=1);

namespace Core\Client;

final class FeatureFlags
{
    public const FLAG_ENABLED = 'r20_f05_enabled';
    public const FLAG_DAG_CACHE_ENABLED = 'r20_f05_dag_cache_enabled';
    public const FLAG_ED25519_REQUIRED = 'r20_f05_ed25519_required';
    public const FLAG_MTLS_SIDECAR_ENABLED = 'r20_f05_mtls_sidecar_enabled';

    /** @var array<string, bool> */
    private const DEFAULTS = [
        self::FLAG_ENABLED => true,
        self::FLAG_DAG_CACHE_ENABLED => true,
        self::FLAG_ED25519_REQUIRED => false,
        self::FLAG_MTLS_SIDECAR_ENABLED => false,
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
            if (array_key_exists($key, self::DEFAULTS)) {
                $this->flags[$key] = $value;
            }
        }
    }

    /**
     * @param array<string, bool> $overrides
     */
    public static function fromEnvironment(array $overrides = []): self
    {
        $resolved = self::DEFAULTS;
        foreach (array_keys(self::DEFAULTS) as $flagName) {
            $envName = strtoupper($flagName);
            $rawValue = getenv($envName);
            if ($rawValue !== false) {
                $parsed = self::parseBool($rawValue);
                if ($parsed !== null) {
                    $resolved[$flagName] = $parsed;
                }
            }
        }

        foreach ($overrides as $key => $value) {
            if (array_key_exists($key, self::DEFAULTS)) {
                $resolved[$key] = $value;
            }
        }

        return new self($resolved);
    }

    public function isEnabled(string $flag): bool
    {
        return $this->flags[$flag] ?? false;
    }

    public function isFeatureEnabled(): bool
    {
        return $this->flags[self::FLAG_ENABLED];
    }

    public function isDagCacheEnabled(): bool
    {
        return $this->flags[self::FLAG_DAG_CACHE_ENABLED];
    }

    public function isEd25519Required(): bool
    {
        return $this->flags[self::FLAG_ED25519_REQUIRED];
    }

    public function isMtlsSidecarEnabled(): bool
    {
        return $this->flags[self::FLAG_MTLS_SIDECAR_ENABLED];
    }

    /**
     * @return array<string, bool>
     */
    public function all(): array
    {
        return $this->flags;
    }

    public function withOverride(string $flag, bool $value): self
    {
        $next = $this->flags;
        if (array_key_exists($flag, self::DEFAULTS)) {
            $next[$flag] = $value;
        }

        return new self($next);
    }

    private static function parseBool(string $raw): ?bool
    {
        $normalized = strtolower(trim($raw));
        if (in_array($normalized, ['1', 'true', 'yes', 'on'], true)) {
            return true;
        }
        if (in_array($normalized, ['0', 'false', 'no', 'off'], true)) {
            return false;
        }

        return null;
    }
}
