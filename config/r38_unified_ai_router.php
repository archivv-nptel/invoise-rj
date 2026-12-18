<?php

declare(strict_types=1);

return [
    'feature_id' => 'R20-F10',
    'contract_id' => 'OWN-04',
    'contract_schema' => 'contracts.ai.router.openai.v1',
    'standalone_mode' => (bool) env('R38_AI_ROUTER_STANDALONE', true),
    'upstream_base_url' => (string) env('R38_AI_ROUTER_UPSTREAM_URL', 'https://api.openai.com/v1/chat/completions'),
    'mtls_enabled' => (bool) env('R38_AI_ROUTER_MTLS_ENABLED', false),
    'mtls_cert_path' => (string) env('R38_AI_ROUTER_MTLS_CERT', ''),
    'mtls_key_path' => (string) env('R38_AI_ROUTER_MTLS_KEY', ''),
    'mtls_ca_path' => (string) env('R38_AI_ROUTER_MTLS_CA', ''),
    'allowed_hosts' => [
        'api.openai.com',
        'generativelanguage.googleapis.com',
        'api.anthropic.com',
    ],
    'circuit_failure_threshold' => (int) env('R38_AI_ROUTER_CIRCUIT_THRESHOLD', 3),
    'circuit_cooldown_seconds' => (int) env('R38_AI_ROUTER_CIRCUIT_COOLDOWN', 30),
    'sla_p99_overhead_ms' => 10.0,
    'degraded_fallback_sla_ms' => 500.0,
    'default_dlp_policy' => 'redact',
    'catalog' => [],
];
