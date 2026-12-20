<?php

declare(strict_types=1);

return [
    'id' => 'R20-F12',
    'name' => 'Typed MCP Server & Tool-Schema Contract',
    'batch' => 3,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/mcp-gateway',
    'alias' => '/api/v2/invoise_rj/typed-mcp-server-tool-schema-contract',
    'samplePayload' => [
                        'contract_version' => 'contracts.mcp.gateway.v1',
                        'tool_name' => 'invoice.list',
                        'risk_level' => 'read_only',
                        'capability_token' => 'replace-with-valid-hmac',
                        'tool_schema' => [
                            'required' => ['limit'],
                            'additionalProperties' => false,
                            'properties' => ['limit' => ['type' => 'integer', 'min' => 1, 'max' => 100]],
                        ],
];
