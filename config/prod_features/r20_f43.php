<?php

declare(strict_types=1);

return [
    'id' => 'R20-F43',
    'name' => 'Multi-Year Ramped B2B Contracts & Co-Term Engine',
    'batch' => 9,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/ramped-contracts',
    'alias' => '/api/v2/invoise_rj/multi-year-ramped-b2b-contracts-co-term',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'contract_id' => 'ctr_ent_2026_01',
                        'customer_id' => 'cust_acme',
                        'currency' => 'USD',
                        'ramps' => [
                            ['phase' => 1, 'start_date' => '2026-01-01', 'end_date' => '2026-12-31', 'seats' => 50, 'unit_price_cents' => 4900, 'months' => 12],
                            ['phase' => 2, 'start_date' => '2027-01-01', 'end_date' => '2027-12-31', 'seats' => 100, 'unit_price_cents' => 4500, 'months' => 12],
                        ],
];
