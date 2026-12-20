<?php

declare(strict_types=1);

return [
    'id' => 'R20-F71',
    'name' => 'Hyper-Local Payment-Method Auto-Selector',
    'batch' => 15,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/hyper-local-payment',
    'alias' => '/api/v2/invoise_rj/hyper-local-payment-method-auto-selector',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'checkout_session_id' => 'chk_in_001',
                        'geo_country_code' => 'IN',
                        'currency' => 'INR',
                        'amount_cents' => 49900,
                        'local_mandate_consent' => true,
                    ],
];
