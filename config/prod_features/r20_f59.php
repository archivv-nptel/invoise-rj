<?php

declare(strict_types=1);

return [
    'id' => 'R20-F59',
    'name' => 'Churn-Save Pause & Downgrade Flow Engine',
    'batch' => 12,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/churn-save-flow',
    'alias' => '/api/v2/invoise_rj/churn-save-pause-downgrade-flow-engine',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'subscription_id' => 'sub_pro_99',
                        'customer_id' => 'cust_99',
                        'current_mrr_cents' => 10000,
                        'currency' => 'USD',
                        'cancel_reason' => 'too_expensive',
                        'buyer_action' => 'accept_offer',
                        'one_click_exit_available' => true,
                    ],
];
