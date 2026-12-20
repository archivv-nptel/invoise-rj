<?php

declare(strict_types=1);

return [
    'id' => 'R20-F49',
    'name' => 'Mid-Cycle Proration & Backdated Rebuilder',
    'batch' => 10,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/proration-rebuilder',
    'alias' => '/api/v2/invoise_rj/mid-cycle-proration-backdated-rebuilder',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'subscription_id' => 'sub_ent_01',
                        'currency' => 'USD',
                        'period_start_ts' => 1767225600,
                        'period_end_ts' => 1769904000,
                        'change_ts' => 1768564800,
                        'old_plan_cents' => 10000,
                        'new_plan_cents' => 30000,
                        'period_closed' => false,
                    ],
];
