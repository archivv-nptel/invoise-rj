<?php

declare(strict_types=1);

$rawMiddleware = env('R20_F03_MIDDLEWARE', 'api');
$middleware = is_array($rawMiddleware)
    ? array_values(array_filter(array_map('trim', $rawMiddleware), static fn (string $item): bool => $item !== ''))
    : array_values(array_filter(array_map('trim', explode(',', (string) $rawMiddleware)), static fn (string $item): bool => $item !== ''));

if ($middleware === []) {
    $middleware = ['api'];
}

$rawAllowedHosts = env('R20_F03_SIDECAR_ALLOWED_HOSTS', '');
$allowedHosts = is_array($rawAllowedHosts)
    ? array_values(array_filter(array_map('trim', $rawAllowedHosts), static fn (string $item): bool => $item !== ''))
    : array_values(array_filter(array_map('trim', explode(',', (string) $rawAllowedHosts)), static fn (string $item): bool => $item !== ''));

$appEnv = (string) env('APP_ENV', 'production');
$defaultAllowFaultInjection = in_array($appEnv, ['local', 'testing'], true);

return [
    'middleware' => $middleware,

    'allow_fault_injection' => filter_var(
        env('R20_F03_ALLOW_FAULT_INJECTION', $defaultAllowFaultInjection),
        FILTER_VALIDATE_BOOLEAN
    ),

    'sidecar' => [
        'mode' => (string) env('R20_F03_SIDECAR_MODE', 'standalone_l1'),
        'endpoint' => env('R20_F03_SIDECAR_ENDPOINT'),
        'allowed_hosts' => $allowedHosts,
        'connect_timeout_ms' => (int) env('R20_F03_CONNECT_TIMEOUT_MS', 1500),
        'sync_timeout_ms' => (int) env('R20_F03_SYNC_TIMEOUT_MS', 5000),
        'media_pdf_timeout_ms' => (int) env('R20_F03_MEDIA_PDF_TIMEOUT_MS', 30000),
        'max_retries' => (int) env('R20_F03_MAX_RETRIES', 3),
        'mtls' => [
            'client_cert_path' => env('R20_F03_MTLS_CLIENT_CERT_PATH'),
            'client_key_path' => env('R20_F03_MTLS_CLIENT_KEY_PATH'),
            'ca_bundle_path' => env('R20_F03_MTLS_CA_BUNDLE_PATH'),
        ],
    ],

    'circuit_breaker' => [
        'failure_threshold' => (int) env('R20_F03_CB_FAILURE_THRESHOLD', 5),
        'open_seconds' => (int) env('R20_F03_CB_OPEN_SECONDS', 30),
        'health_probe_seconds' => (int) env('R20_F03_CB_HEALTH_PROBE_SECONDS', 15),
    ],

    'compaction' => [
        'max_retained_deltas' => (int) env('R20_F03_MAX_RETAINED_DELTAS', 64),
    ],

    'telemetry' => [
        'buffer_capacity' => (int) env('R20_F03_TELEMETRY_BUFFER_CAPACITY', 1000),
    ],
];
