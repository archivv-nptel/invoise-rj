<?php

declare(strict_types=1);

return [
    'enabled' => (bool) env('R20_F07_ENABLED', true),
    'offline_fallback' => (bool) env('R20_F07_OFFLINE_FALLBACK', true),
    'auto_reconcile' => (bool) env('R20_F07_AUTO_RECONCILE', true),
    'dlq_enabled' => (bool) env('R20_F07_DLQ_ENABLED', true),
    'per_target_cb' => (bool) env('R20_F07_PER_TARGET_CB', true),
    'sidecar' => [
        'sidecar_endpoint' => (string) env('R20_F07_SIDECAR_ENDPOINT', 'https://einvoice-svc.meridian.internal/api/v2'),
        'standalone_mode' => (bool) env('R20_F07_STANDALONE_MODE', true),
        'mtls_enabled' => (bool) env('R20_F07_MTLS_ENABLED', false),
        'mtls_cert_path' => (string) env('R20_F07_MTLS_CERT_PATH', ''),
        'mtls_key_path' => (string) env('R20_F07_MTLS_KEY_PATH', ''),
        'mtls_ca_path' => (string) env('R20_F07_MTLS_CA_PATH', ''),
        'timeout_ms' => (int) env('R20_F07_SIDECAR_TIMEOUT_MS', 1500),
        'allow_insecure_local' => (bool) env('R20_F07_ALLOW_INSECURE_LOCAL', false),
    ],
    'circuit_breaker' => [
        'failure_threshold' => (int) env('R20_F07_CB_FAILURE_THRESHOLD', 5),
        'recovery_window_seconds' => (int) env('R20_F07_CB_RECOVERY_WINDOW', 30),
    ],
    'backoff' => [
        'base_delay_ms' => (int) env('R20_F07_BACKOFF_BASE_MS', 100),
        'max_delay_ms' => (int) env('R20_F07_BACKOFF_MAX_MS', 5000),
        'max_attempts' => (int) env('R20_F07_BACKOFF_MAX_ATTEMPTS', 3),
    ],
];
