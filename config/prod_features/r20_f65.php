<?php

declare(strict_types=1);

return [
    'id' => 'R20-F65',
    'name' => 'Automated Chargeback Evidence Assembler',
    'batch' => 13,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/chargeback-evidence',
    'alias' => '/api/v2/invoise_rj/automated-chargeback-evidence-assembler',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'dispute_id' => 'dp_cb_001',
                        'invoice_id' => 'inv_001',
                        'currency' => 'USD',
                        'disputed_amount_cents' => 29900,
                        'reason_code' => 'product_not_received',
                        'hours_until_deadline' => 36,
                        'customer_email' => 'alice@buyer.example',
                        'customer_ip' => '203.0.113.42',
                        'usage_events_count' => 12,
                        'invoice_pdf_sha256' => str_repeat('a', 64),
                    ],
];
