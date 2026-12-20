<?php

declare(strict_types=1);

return [
    'id' => 'R20-F55',
    'name' => 'Global Tax-ID, VIES/GSTIN & Reverse-Charge',
    'batch' => 11,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/global-tax-id',
    'alias' => '/api/v2/invoise_rj/global-tax-id-vies-gstin-reverse-charge',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'regime' => 'EU_VIES',
                        'tax_id' => 'DE123456789',
                        'seller_country' => 'IE',
                        'buyer_country' => 'DE',
                        'invoice_subtotal_cents' => 100000,
                        'domestic_tax_rate_bps' => 2300,
                    ],
];
