<?php

declare(strict_types=1);

return [
    'id' => 'R20-F06',
    'name' => 'Quote-to-R33-Signature-to-Invoice',
    'batch' => 2,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/quote-signature',
    'alias' => '/api/v2/invoise_rj/quote-to-r33-signature-to-invoice',
    'samplePayload' => [
                        'quote_id' => 'qt_2026_101',
                        'client_id' => 'cli_acme_01',
                        'currency' => 'USD',
                        'line_items' => [['sku' => 'ENT-SEAT', 'quantity' => 10, 'unit_price_cents' => 4500]],
                        'r33_signature' => [
                            'signer_email' => 'cfo@acme.test',
                            'envelope_id' => 'env_r33_901',
                            'signature_hmac' => 'replace-with-valid-hmac',
                        ],
];
