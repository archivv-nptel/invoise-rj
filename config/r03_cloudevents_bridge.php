<?php

declare(strict_types=1);

return [
    'feature_id' => 'R20-F13',
    'contract_id' => 'OWN-05',
    'contract_schema' => 'contracts.workflow.cloudevents.v1',
    'signing_secret' => env('R20_F13_CLOUDEVENTS_SIGNING_SECRET', 'r20-f13-meridian-cloudevents-hmac-secret'),
    'signing_key_id' => env('R20_F13_CLOUDEVENTS_SIGNING_KEY_ID', 'r20-f13-k1'),
    'standalone_mode' => (bool) env('R20_F13_STANDALONE_MODE', true),
    'webhook_url' => env('R20_F13_N8N_WEBHOOK_URL', 'https://workflows.meridian.example/n8n/cloudevents'),
    'allowed_hosts' => array_values(array_filter(array_map(
        static fn (string $host): string => trim($host),
        explode(',', (string) env('R20_F13_ALLOWED_HOSTS', ''))
    ))),
    'mtls_enabled' => (bool) env('R20_F13_MTLS_ENABLED', false),
    'mtls_cert_path' => env('R20_F13_MTLS_CERT_PATH', null),
    'mtls_key_path' => env('R20_F13_MTLS_KEY_PATH', null),
    'mtls_ca_path' => env('R20_F13_MTLS_CA_PATH', null),
    'circuit_failure_threshold' => (int) env('R20_F13_CIRCUIT_FAILURE_THRESHOLD', 3),
    'circuit_cooldown_seconds' => (int) env('R20_F13_CIRCUIT_COOLDOWN_SECONDS', 30),
    'max_attempts' => (int) env('R20_F13_MAX_ATTEMPTS', 5),
    'base_backoff_ms' => (int) env('R20_F13_BASE_BACKOFF_MS', 250),
    'max_backoff_ms' => (int) env('R20_F13_MAX_BACKOFF_MS', 30000),
];
