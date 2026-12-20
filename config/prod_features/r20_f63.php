<?php

declare(strict_types=1);

return [
    'id' => 'R20-F63',
    'name' => 'Embedded Invoice-Financing API Bridge',
    'batch' => 13,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/invoice-financing',
    'alias' => '/api/v2/invoise_rj/embedded-invoice-financing-api-bridge',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'invoice_id' => 'inv_net60_01',
                        'buyer_entity_id' => 'buyer_corp_1',
                        'partner_id' => 'factor_partner_a',
                        'currency' => 'USD',
                        'invoice_amount_cents' => 500000,
                        'net_terms_days' => 60,
                        'buyer_credit_score' => 740,
                        'advance_rate_bps' => 8500,
                        'partner_fee_bps' => 200,
                        'merchant_consent_granted' => true,
                    ],
];
