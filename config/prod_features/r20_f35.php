<?php

declare(strict_types=1);

return [
    'id' => 'R20-F35',
    'name' => 'Self-Optimizing Autonomous Domain Agent v2',
    'batch' => 7,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/autonomous-agent-v2',
    'alias' => '/api/v2/invoise_rj/self-optimizing-autonomous-domain-agent-v2',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'objective' => 'Reconcile overdue enterprise invoices and prepare reminders',
                        'max_steps' => 4,
                        'token_budget' => 8000,
                        'steps' => [
                            ['step_id' => 's1', 'tool' => 'query_invoices', 'estimated_tokens' => 1200, 'depends_on' => []],
                            ['step_id' => 's2', 'tool' => 'draft_reminder', 'estimated_tokens' => 1500, 'depends_on' => ['s1']],
                        ],
];
