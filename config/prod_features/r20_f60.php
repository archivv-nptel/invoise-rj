<?php

declare(strict_types=1);

return [
    'id' => 'R20-F60',
    'name' => 'Real-Time SaaS ARR/NRR/Deferred-Rev Engine',
    'batch' => 12,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/realtime-arr-nrr',
    'alias' => '/api/v2/invoise_rj/real-time-saas-arr-nrr-deferred-rev-engine',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'period_label' => '2026-12',
                        'reporting_currency' => 'USD',
                        'starting_mrr_cents' => 1000000,
                        'new_mrr_cents' => 150000,
                        'expansion_mrr_cents' => 120000,
                        'contraction_mrr_cents' => 20000,
                        'churn_mrr_cents' => 30000,
                        'deferred_revenue_cents' => 4500000,
                        'recognized_revenue_cents' => 1220000,
                        'spot_fx_rate_micros' => 1050000,
                        'constant_fx_rate_micros' => 1000000,
                    ],
];
