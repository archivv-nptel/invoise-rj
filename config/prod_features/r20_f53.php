<?php

declare(strict_types=1);

return [
    'id' => 'R20-F53',
    'name' => 'Virtual-IBAN & ACH Lockbox Auto-Reconciler',
    'batch' => 11,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/virtual-iban-reconciler',
    'alias' => '/api/v2/invoise_rj/virtual-iban-ach-lockbox-auto-reconciler',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'bank_feed_tx_id' => 'ob_tx_9001',
                        'virtual_iban_or_ach_ref' => 'DE89370400440532013000',
                        'currency' => 'EUR',
                        'remittance_amount_cents' => 75000,
                        'remittance_reference' => 'INV-2026-8841',
                        'open_invoices' => [
                            ['invoice_id' => 'inv_8841', 'reference_code' => 'INV-2026-8841', 'balance_due_cents' => 100000],
                        ],
];
