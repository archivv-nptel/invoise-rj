<?php

declare(strict_types=1);

return [
    'id' => 'R20-F01',
    'name' => 'TS Billing & Metering Sidecar API',
    'batch' => 1,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/billing-sidecar',
    'alias' => '/api/v2/invoise_rj/ts-billing-metering-sidecar-api',
    'samplePayload' => [
                        'customer_id' => 'cust_acme_01',
                        'currency' => 'USD',
                        'meter_events' => [['metric' => 'api_calls', 'quantity' => 500, 'unit_price_cents' => 2]],
                    ],
];
