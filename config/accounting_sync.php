<?php

declare(strict_types=1);

return [
    'feature_code' => 'R20-F08',
    'standalone_mode' => (bool) env('R20_F08_STANDALONE_MODE', true),

    'sidecar' => [
        'service_name' => (string) env('R20_F08_SIDECAR_SERVICE', 'einvoice-svc'),
        'endpoint_url' => (string) env(
            'R20_F08_SIDECAR_ENDPOINT',
            'https://einvoice-svc.meridian.example/v1/accounting/dispatch'
        ),
        'allow_insecure_http' => (bool) env('R20_F08_ALLOW_INSECURE_HTTP', false),
        'timeout_ms' => (int) env('R20_F08_SIDECAR_TIMEOUT_MS', 400),
        'mtls' => [
            'enabled' => (bool) env('R20_F08_MTLS_ENABLED', true),
            'cert_path' => (string) env('R20_F08_MTLS_CERT_PATH', '/etc/ssl/certs/einvoice-svc-client.pem'),
            'key_path' => (string) env('R20_F08_MTLS_KEY_PATH', '/etc/ssl/private/einvoice-svc-client.key'),
            'ca_bundle_path' => (string) env('R20_F08_MTLS_CA_PATH', '/etc/ssl/certs/einvoice-svc-ca.pem'),
        ],
        'circuit_breaker' => [
            'failure_threshold' => (int) env('R20_F08_CB_FAILURE_THRESHOLD', 3),
            'open_seconds' => (int) env('R20_F08_CB_OPEN_SECONDS', 30),
        ],
    ],

    'isolate' => [
        'cpu_quota_ms' => (float) env('R20_F08_ISOLATE_CPU_QUOTA_MS', 5.0),
        'memory_quota_bytes' => (int) env('R20_F08_ISOLATE_MEMORY_QUOTA_BYTES', 16777216),
        'cold_start_budget_ms' => (float) env('R20_F08_ISOLATE_COLD_START_BUDGET_MS', 20.0),
        'max_pool_size' => (int) env('R20_F08_ISOLATE_MAX_POOL_SIZE', 32),
    ],
];
