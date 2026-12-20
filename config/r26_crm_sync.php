<?php

declare(strict_types=1);

return [
    'mode' => env('R26_CRM_SYNC_MODE', 'standalone_l1'),
    'endpoint' => env('R26_CRM_SYNC_ENDPOINT', null),
    'allowed_hosts' => array_values(array_filter(array_map(
        static fn (string $host): string => trim($host),
        explode(',', (string) env('R26_CRM_SYNC_ALLOWED_HOSTS', ''))
    ), static fn (string $host): bool => $host !== '')),
    'connect_timeout_ms' => (int) env('R26_CRM_SYNC_CONNECT_TIMEOUT_MS', 500),
    'sync_timeout_ms' => (int) env('R26_CRM_SYNC_SYNC_TIMEOUT_MS', 900),
    'max_retries' => (int) env('R26_CRM_SYNC_MAX_RETRIES', 3),
    'mtls' => [
        'cert' => env('R26_CRM_SYNC_MTLS_CERT', null),
        'key' => env('R26_CRM_SYNC_MTLS_KEY', null),
        'ca' => env('R26_CRM_SYNC_MTLS_CA', null),
    ],
    'circuit_breaker' => [
        'failure_threshold' => (int) env('R26_CRM_SYNC_CB_FAILURE_THRESHOLD', 5),
        'open_timeout_seconds' => (float) env('R26_CRM_SYNC_CB_OPEN_TIMEOUT_SECONDS', 30.0),
        'health_probe_interval_seconds' => (float) env('R26_CRM_SYNC_CB_HEALTH_PROBE_INTERVAL_SECONDS', 15.0),
    ],
    'webhook_secret' => env('R26_CRM_SYNC_WEBHOOK_SECRET', ''),
    'allow_fault_injection' => env('R26_CRM_SYNC_ALLOW_FAULT_INJECTION', null),
    'middleware' => ['api'],
];
