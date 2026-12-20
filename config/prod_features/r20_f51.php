<?php

declare(strict_types=1);

return [
    'id' => 'R20-F51',
    'name' => 'AI Predictive Dunning & Recovery Engine',
    'batch' => 11,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/predictive-dunning',
    'alias' => '/api/v2/invoise_rj/ai-predictive-dunning-recovery-engine',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'invoice_id' => 'inv_fail_2026_11',
                        'customer_id' => 'cust_saas_01',
                        'amount_cents' => 49000,
                        'currency' => 'USD',
                        'decline_code' => 'insufficient_funds',
                        'attempts_last_30d' => 2,
                        'local_hour' => 11,
                        'payday_day_of_month' => 1,
                        'customer_opted_out' => false,
                    ],
];
