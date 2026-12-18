<?php

declare(strict_types=1);

return [
    'feature' => 'R20-F15',
    'contract_id' => 'Core-Unique',
    'contract_schema' => 'internal.core.v1',
    'sla' => [
        'max_runtime_seconds' => 480.0,
        'fallback_latency_budget_ms' => 500,
    ],
    'idor_fuzzer' => [
        'default_vector_count' => 12,
        'default_seed' => 'r20-f15-hermetic-seed',
    ],
    'adapter' => [
        'standalone_mode' => (bool) env('R20_F15_STANDALONE_MODE', true),
        'broker_endpoint' => env('R20_F15_BROKER_ENDPOINT', null),
        'mtls_enabled' => (bool) env('R20_F15_MTLS_ENABLED', false),
        'client_cert_path' => env('R20_F15_MTLS_CLIENT_CERT', null),
        'client_key_path' => env('R20_F15_MTLS_CLIENT_KEY', null),
        'ca_bundle_path' => env('R20_F15_MTLS_CA_BUNDLE', null),
        'allowed_hosts' => array_values(array_filter(
            array_map('trim', explode(',', (string) env('R20_F15_ALLOWED_HOSTS', '')))
        )),
        'timeout_ms' => (int) env('R20_F15_TIMEOUT_MS', 250),
        'failure_threshold' => (int) env('R20_F15_FAILURE_THRESHOLD', 3),
        'reset_timeout_seconds' => (int) env('R20_F15_RESET_TIMEOUT_SECONDS', 30),
    ],
];
