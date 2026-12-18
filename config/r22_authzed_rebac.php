<?php

declare(strict_types=1);

return [
    'feature_id' => 'R20-F09',
    'contract' => [
        'id' => 'OWN-19',
        'package' => 'contracts.auth.rebac.grpc.v1',
    ],
    'cloudevents' => [
        'type' => 'com.meridian.r20.r22_authzed_rebac_tenant_isolation.v1',
        'source' => '/invoise-rj/r20-f09',
    ],
    'standalone_mode' => (bool) env('R22_REBAC_STANDALONE_MODE', true),
    'endpoint_url' => (string) env(
        'R22_REBAC_AUTHZED_ENDPOINT',
        'https://authzed.meridian.example/v1/permissions/check',
    ),
    'mtls' => [
        'enabled' => (bool) env('R22_REBAC_MTLS_ENABLED', false),
        'client_cert_path' => (string) env('R22_REBAC_MTLS_CERT_PATH', ''),
        'client_key_path' => (string) env('R22_REBAC_MTLS_KEY_PATH', ''),
        'ca_bundle_path' => (string) env('R22_REBAC_MTLS_CA_PATH', ''),
    ],
    'circuit_breaker' => [
        'failure_threshold' => (int) env('R22_REBAC_CB_FAILURE_THRESHOLD', 5),
        'window_seconds' => (int) env('R22_REBAC_CB_WINDOW_SECONDS', 30),
        'recovery_timeout_seconds' => (int) env('R22_REBAC_CB_RECOVERY_SECONDS', 30),
        'half_open_success_threshold' => (int) env('R22_REBAC_CB_HALF_OPEN_SUCCESSES', 1),
    ],
    'rate_limiter' => [
        'capacity' => (int) env('R22_REBAC_RATE_CAPACITY', 100),
        'refill_rate_per_second' => (float) env('R22_REBAC_RATE_REFILL', 20.0),
        'min_capacity' => (int) env('R22_REBAC_RATE_MIN_CAPACITY', 10),
        'max_capacity' => (int) env('R22_REBAC_RATE_MAX_CAPACITY', 250),
    ],
    'sla' => [
        'target_availability_pct' => 99.95,
        'degraded_fallback_budget_ms' => 500,
    ],
];
