<?php

declare(strict_types=1);

$rawAllowedHosts = (string) env('R20_F02_ALLOWED_HOSTS', '');
$allowedHosts = array_values(array_filter(
    array_map(
        static fn (string $host): string => trim($host),
        explode(',', $rawAllowedHosts)
    ),
    static fn (string $host): bool => $host !== ''
));

return [
    'middleware' => array_values(array_filter(explode(',', (string) env('R20_F02_MIDDLEWARE', 'api')))),
    'allow_fault_injection' => (bool) env('R20_F02_ALLOW_FAULT_INJECTION', env('APP_ENV', 'production') !== 'production'),
    'mode' => (string) env('R20_F02_SIDECAR_MODE', 'standalone_l1'),
    'endpoint' => (string) env('R20_F02_SIDECAR_ENDPOINT', ''),
    'require_mtls' => filter_var(env('R20_F02_REQUIRE_MTLS', false), FILTER_VALIDATE_BOOLEAN),
    'cert_path' => (string) env('R20_F02_MTLS_CERT_PATH', ''),
    'key_path' => (string) env('R20_F02_MTLS_KEY_PATH', ''),
    'ca_path' => (string) env('R20_F02_MTLS_CA_PATH', ''),
    'connect_timeout_ms' => (int) env('R20_F02_CONNECT_TIMEOUT_MS', 1500),
    'sync_timeout_ms' => (int) env('R20_F02_SYNC_TIMEOUT_MS', 5000),
    'media_pdf_timeout_ms' => (int) env('R20_F02_MEDIA_PDF_TIMEOUT_MS', 30000),
    'max_retries' => (int) env('R20_F02_MAX_RETRIES', 3),
    'circuit_breaker' => [
        'failure_threshold' => (int) env('R20_F02_CB_FAILURE_THRESHOLD', 5),
        'open_timeout_seconds' => (float) env('R20_F02_CB_OPEN_TIMEOUT_SECONDS', 30.0),
        'health_probe_interval_seconds' => (float) env('R20_F02_CB_HEALTH_PROBE_INTERVAL_SECONDS', 15.0),
    ],
    'memory_soft_ceiling_mb' => (int) env('R20_F02_MEMORY_SOFT_CEILING_MB', 512),
    'allowed_hosts' => $allowedHosts,
];
