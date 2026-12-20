<?php

declare(strict_types=1);

return [
    'id' => 'R20-F57',
    'name' => 'Double-Entry Sub-Ledger & GL Journal Sync',
    'batch' => 12,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/double-entry-subledger',
    'alias' => '/api/v2/invoise_rj/double-entry-sub-ledger-gl-journal-sync',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'journal_ref' => 'JE-2026-12-001',
                        'accounting_period' => '2026-12',
                        'period_locked' => false,
                        'erp_target' => 'netsuite',
                        'currency' => 'USD',
                        'allowed_coa_codes' => ['1200-AR', '4000-REV', '2100-DEFREV'],
                        'lines' => [
                            ['account_code' => '1200-AR', 'debit_cents' => 100000, 'credit_cents' => 0, 'memo' => 'Invoice receivable'],
                            ['account_code' => '2100-DEFREV', 'debit_cents' => 0, 'credit_cents' => 100000, 'memo' => 'Deferred SaaS rev'],
                        ],
];
