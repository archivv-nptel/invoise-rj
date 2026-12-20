<?php

declare(strict_types=1);

return [
    'id' => 'R20-F74',
    'name' => 'Credit-Limit & Net-30/60 Risk Enforcement',
    'batch' => 15,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/credit-limit-risk',
    'alias' => '/api/v2/invoise_rj/credit-limit-net-30-60-risk-enforcement',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'account_id' => 'acct_ent_88',
                        'currency' => 'USD',
                        'payment_terms' => 'net_60',
                        'credit_limit_cents' => 1000000,
                        'current_ar_exposure_cents' => 750000,
                        'pending_order_cents' => 200000,
                        'is_vip' => false,
                        'vip_grace_buffer_bps' => 1000,
                        'finance_override_approved' => false,
                    ],
];
