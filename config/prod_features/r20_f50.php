<?php

declare(strict_types=1);

return [
    'id' => 'R20-F50',
    'name' => 'Smart Payment-Rail Router (Card->ACH/UPI)',
    'batch' => 10,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/payment-rail-router',
    'alias' => '/api/v2/invoise_rj/smart-payment-rail-router-card-ach-upi',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'invoice_id' => 'inv_b2b_2026_99',
                        'currency' => 'USD',
                        'amount_cents' => 500000,
                        'payment_method_token' => 'pm_tok_ach_verified_01',
                        'steer_threshold_cents' => 200000,
                    ],
];
