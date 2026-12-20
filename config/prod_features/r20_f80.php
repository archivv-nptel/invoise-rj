<?php

declare(strict_types=1);

return [
    'id' => 'R20-F80',
    'name' => 'Autonomous Natural-Language AI Execution',
    'batch' => 16,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/nl-ai-execution',
    'alias' => '/api/v2/invoise_rj/autonomous-natural-language-ai-execution',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'execution_id' => 'nl_exec_001',
                        'mcp_action' => 'draft_invoice_or_quote',
                        'subtotal_cents' => 200000,
                        'tax_rate_bps' => 1800,
                        'auto_wire_payout_requested' => false,
                        'hitl_dual_approved' => false,
                    ],
];
