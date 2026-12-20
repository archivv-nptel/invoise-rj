<?php

declare(strict_types=1);

return [
    'id' => 'R20-F68',
    'name' => 'Milestone, Progress & Retainer Burn-Down',
    'batch' => 14,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/retainer-burndown',
    'alias' => '/api/v2/invoise_rj/milestone-progress-retainer-burn-down',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'contract_id' => 'ctr_agency_01',
                        'client_id' => 'cli_brand_1',
                        'billing_mode' => 'retainer',
                        'currency' => 'USD',
                        'contract_cap_cents' => 1000000,
                        'prior_drawn_cents' => 650000,
                        'current_draw_cents' => 200000,
                        'hourly_rate_cents' => 15000,
                        'unbilled_hours_minutes' => 90,
                    ],
];
