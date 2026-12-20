<?php

declare(strict_types=1);

return [
    'id' => 'R20-F07',
    'name' => 'Automated Bank Feed Reconciliation',
    'batch' => 2,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/bank-reconciliation',
    'alias' => '/api/v2/invoise_rj/automated-bank-feed-reconciliation',
    'samplePayload' => [
                        'downstream_target' => 'plaid_bank_feed',
                        'transactions' => [['tx_id' => 'tx_001', 'amount_cents' => 12500, 'currency' => 'USD', 'reference' => 'INV-2026-01']],
                        'invoices' => [['invoice_id' => 'inv_001', 'amount_cents' => 12500, 'currency' => 'USD', 'reference' => 'INV-2026-01']],
                    ],
];
