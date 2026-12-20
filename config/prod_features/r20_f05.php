<?php

declare(strict_types=1);

return [
    'id' => 'R20-F05',
    'name' => 'Client Self-Service Payment Portals',
    'batch' => 1,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/payment-portals',
    'alias' => '/api/v2/invoise_rj/client-self-service-payment-portals',
    'samplePayload' => [
                        'client_id' => 'cli_portal_01',
                        'invoice_id' => 'inv_2026_001',
                        'payment_token_ref' => 'pm_tok_sample_ref',
                        'policy_dag' => ['verify_client' => ['authorize_payment'], 'authorize_payment' => ['seal_receipt'], 'seal_receipt' => []],
                    ],
];
