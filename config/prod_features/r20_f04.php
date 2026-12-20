<?php

declare(strict_types=1);

return [
    'id' => 'R20-F04',
    'name' => 'R26 CRM Deal-to-Invoice Auto-Sync',
    'batch' => 1,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/crm-sync',
    'alias' => '/api/v2/invoise_rj/r26-crm-deal-to-invoice-auto-sync',
    'samplePayload' => [
                        'deal_id' => 'deal_r26_402',
                        'account_name' => 'Acme Corp',
                        'deal_stage' => 'closed_won',
                        'currency' => 'USD',
                        'payment_terms_days' => 30,
                        'line_items' => [['sku' => 'ENT-ANNUAL', 'quantity' => 1, 'unit_price_cents' => 9900]],
                    ],
];
