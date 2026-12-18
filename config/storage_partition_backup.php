<?php

declare(strict_types=1);

return [
    'standalone_mode' => (bool) env('R20_F17_STANDALONE_MODE', true),
    'default_endpoint_url' => (string) env(
        'R20_F17_OBJECT_STORE_ENDPOINT_URL',
        'https://storage-control.meridian.example/v1/object-store/manifests'
    ),
    'default_bucket_uri' => (string) env(
        'R20_F17_DEFAULT_BUCKET_URI',
        's3://meridian-invoise-rj-backups/r20-f17'
    ),
    'default_storage_class' => (string) env('R20_F17_DEFAULT_STORAGE_CLASS', 'STANDARD_IA'),
    'default_hash_buckets' => (int) env('R20_F17_DEFAULT_HASH_BUCKETS', 32),
    'default_pitr_retention_days' => (int) env('R20_F17_DEFAULT_PITR_RETENTION_DAYS', 35),
    'mtls_enabled' => (bool) env('R20_F17_MTLS_ENABLED', false),
    'mtls_cert_path' => env('R20_F17_MTLS_CERT_PATH'),
    'mtls_key_path' => env('R20_F17_MTLS_KEY_PATH'),
    'mtls_ca_path' => env('R20_F17_MTLS_CA_PATH'),
    'circuit_failure_threshold' => (int) env('R20_F17_CIRCUIT_FAILURE_THRESHOLD', 3),
    'circuit_cooldown_seconds' => (int) env('R20_F17_CIRCUIT_COOLDOWN_SECONDS', 30),
    'allowed_hosts' => array_filter(
        array_map('trim', explode(',', (string) env('R20_F17_ALLOWED_HOSTS', '')))
    ),
];
