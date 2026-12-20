<?php

declare(strict_types=1);

return [
    'id' => 'R20-F56',
    'name' => 'Interactive Quote-to-Cash & R33 E-Sign Bridge',
    'batch' => 12,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/quote-to-cash',
    'alias' => '/api/v2/invoise_rj/interactive-quote-to-cash-r33-esign-bridge',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'quote_id' => 'qt_ent_2026_01',
                        'quote_version' => 2,
                        'signed_quote_version' => 2,
                        'r33_envelope_id' => 'env_r33_9901',
                        'signer_email' => 'cfo@acme.example',
                        'signed_at' => 1766100000,
                        'currency' => 'USD',
                        'discount_bps' => 1000,
                        'line_items' => [
                            ['sku' => 'seat-enterprise', 'quantity' => 50, 'unit_price_cents' => 4900],
                        ],
];
