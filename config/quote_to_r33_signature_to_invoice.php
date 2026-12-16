<?php

declare(strict_types=1);

return [
    'enabled' => (bool) env('R20_F06_ENABLED', true),
    'offline_fallback' => (bool) env('R20_F06_OFFLINE_FALLBACK', true),
    'spill_to_disk_enabled' => (bool) env('R20_F06_SPILL_TO_DISK', true),
    'rrf_enabled' => (bool) env('R20_F06_RRF_ENABLED', true),
    'bitmap_prefilter_enabled' => (bool) env('R20_F06_BITMAP_PREFILTER', true),
    'memory_ceiling_bytes' => (int) env('R20_F06_MEMORY_CEILING_BYTES', 536870912),
    'rrf_k' => (int) env('R20_F06_RRF_K', 60),
    'cursor_secret' => (string) env('R20_F06_CURSOR_SECRET', 'r20-f06-default-cursor-secret'),
    'sidecar' => [
        'sidecar_endpoint' => (string) env('R20_F06_SIDECAR_ENDPOINT', 'https://einvoice-svc.internal.local:8443'),
        'standalone_mode' => (bool) env('R20_F06_STANDALONE_MODE', true),
        'mtls_enabled' => (bool) env('R20_F06_MTLS_ENABLED', false),
        'mtls_cert_path' => (string) env('R20_F06_MTLS_CERT_PATH', ''),
        'mtls_key_path' => (string) env('R20_F06_MTLS_KEY_PATH', ''),
        'mtls_ca_path' => (string) env('R20_F06_MTLS_CA_PATH', ''),
        'timeout_ms' => (int) env('R20_F06_SIDECAR_TIMEOUT_MS', 250),
        'allow_insecure_local' => (bool) env('R20_F06_ALLOW_INSECURE_LOCAL', false),
    ],
    'circuit_breaker' => [
        'failure_threshold' => (int) env('R20_F06_CB_FAILURE_THRESHOLD', 5),
        'recovery_window_seconds' => (int) env('R20_F06_CB_RECOVERY_WINDOW', 30),
    ],
];
