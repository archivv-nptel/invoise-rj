<?php

declare(strict_types=1);

return [
    'id' => 'R20-F08',
    'name' => 'Accounting Sync (Xero/QuickBooks/Tally)',
    'batch' => 2,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/accounting-sync',
    'alias' => '/api/v2/invoise_rj/accounting-sync-xero-quickbooks-tally',
    'samplePayload' => [
                        'provider' => 'xero',
                        'abi_version' => 'xero.v2',
                        'capabilities' => ['journal:write', 'ledger:read'],
                        'cpu_quota_ms' => 500,
                        'ram_quota_mb' => 64,
                        'journal_entries' => [
                            ['account_code' => '1200', 'debit_cents' => 5000, 'credit_cents' => 0, 'currency' => 'USD'],
                            ['account_code' => '4000', 'debit_cents' => 0, 'credit_cents' => 5000, 'currency' => 'USD'],
                        ],
];
