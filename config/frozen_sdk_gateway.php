<?php

declare(strict_types=1);

return [
    'standalone_mode' => filter_var(env('R20_F16_STANDALONE_MODE', true), FILTER_VALIDATE_BOOLEAN),
    'registry_url' => env('R20_F16_REGISTRY_URL', 'https://registry.meridian.example/sdk/v1/contracts'),
    'key_prefix' => env('R20_F16_KEY_PREFIX', 'inv_v1'),
    'key_pepper' => env('R20_F16_KEY_PEPPER', 'r20-f16-default-key-pepper'),
    'default_ttl_seconds' => (int) env('R20_F16_DEFAULT_TTL_SECONDS', 2592000),
    'mtls_enabled' => filter_var(env('R20_F16_MTLS_ENABLED', false), FILTER_VALIDATE_BOOLEAN),
    'mtls_cert_path' => env('R20_F16_MTLS_CERT_PATH'),
    'mtls_key_path' => env('R20_F16_MTLS_KEY_PATH'),
    'mtls_ca_path' => env('R20_F16_MTLS_CA_PATH'),
    'circuit_failure_threshold' => (int) env('R20_F16_CIRCUIT_FAILURE_THRESHOLD', 3),
    'circuit_cooldown_seconds' => (int) env('R20_F16_CIRCUIT_COOLDOWN_SECONDS', 30),
    'allowed_hosts' => array_values(array_filter(array_map(
        static fn (string $host): string => trim($host),
        explode(',', (string) env('R20_F16_ALLOWED_HOSTS', ''))
    ), static fn (string $host): bool => $host !== '')),
];
