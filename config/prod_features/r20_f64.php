<?php

declare(strict_types=1);

return [
    'id' => 'R20-F64',
    'name' => 'Plan-Migration & Grandfathering Orchestrator',
    'batch' => 13,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/plan-migration',
    'alias' => '/api/v2/invoise_rj/plan-migration-grandfathering-orchestrator',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'migration_id' => 'mig_2026_q4',
                        'legacy_plan_id' => 'plan_pro_v1',
                        'target_plan_id' => 'plan_pro_v2',
                        'currency' => 'USD',
                        'legacy_price_cents' => 4900,
                        'new_price_cents' => 5900,
                        'cohort_size' => 50000,
                        'wave_batch_size' => 5000,
                        'notice_lead_days' => 30,
                        'grandfather_cohort' => false,
                    ],
];
