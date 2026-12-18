<?php

declare(strict_types=1);

return [
    'feature_code' => 'R20-F12',
    'contract_id' => 'OWN-20',
    'contract_name' => 'contracts.mcp.gateway.v1',
    'cloudevent_type' => 'com.meridian.r20.typed_mcp_server_tool_schema_contract.v1',
    'cloudevent_source' => '/invoise-rj/r20-f12',
    'standalone_mode' => (bool) env('R20_F12_MCP_STANDALONE_MODE', true),
    'upstream_url' => env('R20_F12_MCP_UPSTREAM_URL', null),
    'allowed_hosts' => array_values(array_filter(
        array_map('trim', explode(',', (string) env('R20_F12_MCP_ALLOWED_HOSTS', '')))
    )),
    'capability_secret' => env('R20_F12_CAPABILITY_SECRET', 'r22-default-capability-signing-secret'),
    'sla' => [
        'policy_proxy_overhead_ms' => 8,
        'degraded_fallback_ms' => 500,
    ],
    'circuit_breaker' => [
        'failure_threshold' => (int) env('R20_F12_CIRCUIT_FAILURE_THRESHOLD', 3),
        'recovery_seconds' => (int) env('R20_F12_CIRCUIT_RECOVERY_SECONDS', 30),
    ],
    'mtls' => [
        'cert_path' => env('R20_F12_MTLS_CERT_PATH', null),
        'key_path' => env('R20_F12_MTLS_KEY_PATH', null),
        'ca_path' => env('R20_F12_MTLS_CA_PATH', null),
    ],
];
