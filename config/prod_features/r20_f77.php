<?php

declare(strict_types=1);

return [
    'id' => 'R20-F77',
    'name' => 'MCP Billing & AR-Intelligence Server',
    'batch' => 16,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/mcp-billing-server',
    'alias' => '/api/v2/invoise_rj/mcp-billing-ar-intelligence-server',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'request_id' => 'mcp_req_001',
                        'agent_id' => 'agent_r38_finance',
                        'tool_name' => 'issue_credit_note',
                        'granted_scopes' => ['r22:billing:read', 'r22:billing:write'],
                        'requested_credit_cents' => 25000,
                        'opa_credit_cap_cents' => 50000,
                    ],
];
