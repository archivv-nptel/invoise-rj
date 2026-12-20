<?php

declare(strict_types=1);

return [
    'id' => 'R20-F02',
    'name' => 'Multi-Currency & Automated Tax/GST',
    'batch' => 1,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/tax-fx',
    'alias' => '/api/v2/invoise_rj/multi-currency-automated-tax-gst',
    'samplePayload' => [
                        'base_currency' => 'USD',
                        'target_currency' => 'INR',
                        'jurisdiction' => 'IN-PB',
                        'seller_state' => 'PB',
                        'buyer_state' => 'PB',
                        'line_items' => [['description' => 'Pro Plan', 'amount_cents' => 1900, 'tax_rate_bps' => 1800]],
                    ],
];
