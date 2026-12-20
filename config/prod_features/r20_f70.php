<?php

declare(strict_types=1);

return [
    'id' => 'R20-F70',
    'name' => 'Historical Usage Pricing-Model Simulator',
    'batch' => 14,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/pricing-simulator',
    'alias' => '/api/v2/invoise_rj/historical-usage-pricing-model-simulator',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'simulation_id' => 'sim_usage_2026',
                        'currency' => 'USD',
                        'current_unit_price_cents' => 10,
                        'draft_unit_price_cents' => 12,
                        'elasticity_band_bps' => 500,
                        'customers' => [
                            ['customer_id' => 'cust_1', 'usage_units_90d' => 10000],
                            ['customer_id' => 'cust_2', 'usage_units_90d' => 25000],
                        ],
];
