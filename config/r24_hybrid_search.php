<?php

declare(strict_types=1);

return [
    'bm25' => [
        'k1' => (float) env('R24_HYBRID_BM25_K1', 1.2),
        'b' => (float) env('R24_HYBRID_BM25_B', 0.75),
    ],
    'ranking' => [
        'rrf_k' => (int) env('R24_HYBRID_RRF_K', 60),
        'p95_sla_ms' => (float) env('R24_HYBRID_P95_SLA_MS', 45.0),
    ],
    'adapter' => [
        'standalone_mode' => (bool) env('R24_HYBRID_STANDALONE_MODE', true),
        'vector_endpoint' => env('R24_HYBRID_VECTOR_ENDPOINT', null),
        'mtls_enabled' => (bool) env('R24_HYBRID_MTLS_ENABLED', false),
        'client_cert_path' => env('R24_HYBRID_CLIENT_CERT_PATH', null),
        'client_key_path' => env('R24_HYBRID_CLIENT_KEY_PATH', null),
        'ca_bundle_path' => env('R24_HYBRID_CA_BUNDLE_PATH', null),
        'allowed_hosts' => array_values(array_filter(
            array_map('trim', explode(',', (string) env('R24_HYBRID_ALLOWED_HOSTS', '')))
        )),
        'timeout_ms' => (int) env('R24_HYBRID_TIMEOUT_MS', 200),
        'failure_threshold' => (int) env('R24_HYBRID_FAILURE_THRESHOLD', 3),
        'reset_timeout_seconds' => (int) env('R24_HYBRID_RESET_TIMEOUT_SECONDS', 30),
    ],
];
