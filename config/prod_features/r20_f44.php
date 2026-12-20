<?php

declare(strict_types=1);

return [
    'id' => 'R20-F44',
    'name' => 'Automated ASC 606 / IFRS 15 Revenue Recognition Engine',
    'batch' => 9,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/asc606-revrec',
    'alias' => '/api/v2/invoise_rj/automated-asc-606-ifrs-15-revrec-engine',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'contract_id' => 'ctr_revrec_01',
                        'accounting_standard' => 'ASC_606',
                        'currency' => 'USD',
                        'total_transaction_price_cents' => 120000,
                        'elapsed_days' => 90,
                        'obligations' => [
                            ['obligation_id' => 'ob_impl', 'name' => 'Onboarding', 'ssp_cents' => 20000, 'recognition_type' => 'point_in_time', 'service_days' => 1],
                            ['obligation_id' => 'ob_saas', 'name' => 'Annual SaaS', 'ssp_cents' => 100000, 'recognition_type' => 'ratable', 'service_days' => 365],
                        ],
];
