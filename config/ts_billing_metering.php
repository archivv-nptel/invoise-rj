<?php

declare(strict_types=1);

$rawAllowedHosts = (string) env('TS_SIDECAR_ALLOWED_HOSTS', '');
$allowedHosts = array_values(array_filter(
    array_map('trim', explode(',', $rawAllowedHosts)),
    static fn (string $host): bool => $host !== ''
));

return [
    'mode' => (string) env('TS_SIDECAR_MODE', 'standalone_l1'),
    'endpoint' => (string) env('TS_SIDECAR_ENDPOINT', ''),
    'require_mtls' => (bool) env('TS_SIDECAR_REQUIRE_MTLS', false),
    'cert_path' => (string) env('TS_SIDECAR_CERT_PATH', ''),
    'key_path' => (string) env('TS_SIDECAR_KEY_PATH', ''),
    'ca_path' => (string) env('TS_SIDECAR_CA_PATH', ''),
    'allowed_hosts' => $allowedHosts,
    'connect_timeout_ms' => (int) env('TS_SIDECAR_CONNECT_TIMEOUT_MS', 1500),
    'sync_timeout_ms' => (int) env('TS_SIDECAR_SYNC_TIMEOUT_MS', 5000),
    'media_pdf_timeout_ms' => (int) env('TS_SIDECAR_MEDIA_PDF_TIMEOUT_MS', 30000),
    'max_retries' => (int) env('TS_SIDECAR_MAX_RETRIES', 3),
    'circuit_breaker' => [
        'failure_threshold' => (int) env('TS_SIDECAR_CB_FAILURE_THRESHOLD', 5),
        'open_duration_seconds' => (float) env('TS_SIDECAR_CB_OPEN_DURATION_SECONDS', 30.0),
        'health_probe_interval_seconds' => (float) env('TS_SIDECAR_CB_HEALTH_PROBE_INTERVAL_SECONDS', 15.0),
    ],
];
