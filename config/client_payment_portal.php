<?php

declare(strict_types=1);

$rawAllowedHosts = (string) env('CLIENT_PAYMENT_PORTAL_ALLOWED_HOSTS', '');
$allowedHosts = array_values(array_filter(
    array_map(
        static fn (string $host): string => trim($host),
        explode(',', $rawAllowedHosts)
    ),
    static fn (string $host): bool => $host !== ''
));

return [
    'mode' => (string) env('CLIENT_PAYMENT_PORTAL_MODE', 'standalone_l1'),
    'endpoint' => (string) env('CLIENT_PAYMENT_PORTAL_ENDPOINT', ''),
    'allowed_hosts' => $allowedHosts,
    'connect_timeout_ms' => (int) env('CLIENT_PAYMENT_PORTAL_CONNECT_TIMEOUT_MS', 1000),
    'sync_timeout_ms' => (int) env('CLIENT_PAYMENT_PORTAL_SYNC_TIMEOUT_MS', 3000),
    'max_retries' => (int) env('CLIENT_PAYMENT_PORTAL_MAX_RETRIES', 2),
    'mtls' => [
        'enabled' => (bool) env('CLIENT_PAYMENT_PORTAL_MTLS_ENABLED', false),
        'cert_path' => (string) env('CLIENT_PAYMENT_PORTAL_MTLS_CERT_PATH', ''),
        'key_path' => (string) env('CLIENT_PAYMENT_PORTAL_MTLS_KEY_PATH', ''),
        'ca_bundle_path' => (string) env('CLIENT_PAYMENT_PORTAL_MTLS_CA_BUNDLE_PATH', ''),
    ],
    'allow_fault_injection' => (bool) env('CLIENT_PAYMENT_PORTAL_ALLOW_FAULT_INJECTION', true),
    'middleware' => ['api'],
];
