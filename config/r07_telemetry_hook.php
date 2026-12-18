<?php

declare(strict_types=1);

return [
    'contract_id' => 'OWN-14',
    'contract_schema' => 'contracts.telemetry.otel.v1',
    'cloudevent_type' => 'com.meridian.r20.r07_telemetry_error_usage_metering_hook.v1',
    'cloudevent_source' => '/invoise-rj/r20-f11',
    'api_base_path' => '/api/v2/invoise_rj/r07-telemetry-error-usage-metering-hook',

    'sampler' => [
        'nominal_sample_rate' => (float) env('R20_F11_NOMINAL_SAMPLE_RATE', 0.10),
        'high_latency_threshold_ms' => (float) env('R20_F11_HIGH_LATENCY_THRESHOLD_MS', 1000.0),
        'cost_anomaly_threshold_usd' => (float) env('R20_F11_COST_ANOMALY_THRESHOLD_USD', 0.50),
        'token_anomaly_threshold' => (int) env('R20_F11_TOKEN_ANOMALY_THRESHOLD', 50000),
    ],

    'slo' => [
        'default_target' => (float) env('R20_F11_SLO_DEFAULT_TARGET', 0.999),
        'max_cpu_overhead_pct' => (float) env('R20_F11_MAX_CPU_OVERHEAD_PCT', 1.5),
    ],

    'adapter' => [
        'standalone_mode' => (bool) env('R20_F11_STANDALONE_MODE', true),
        'otlp_endpoint' => env('R20_F11_OTLP_ENDPOINT'),
        'mtls_enabled' => (bool) env('R20_F11_MTLS_ENABLED', false),
        'client_cert_path' => env('R20_F11_MTLS_CLIENT_CERT'),
        'client_key_path' => env('R20_F11_MTLS_CLIENT_KEY'),
        'ca_bundle_path' => env('R20_F11_MTLS_CA_BUNDLE'),
        'allowed_hosts' => array_values(array_filter(
            array_map('trim', explode(',', (string) env('R20_F11_ALLOWED_HOSTS', '')))
        )),
        'timeout_ms' => (int) env('R20_F11_TIMEOUT_MS', 250),
        'failure_threshold' => (int) env('R20_F11_CB_FAILURE_THRESHOLD', 3),
        'reset_timeout_seconds' => (int) env('R20_F11_CB_RESET_SECONDS', 30),
    ],
];
