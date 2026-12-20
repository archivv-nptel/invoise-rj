<?php

declare(strict_types=1);

return [
    'id' => 'R20-F42',
    'name' => 'Prepaid Credit Wallet & Auto-Top-Up Ledger',
    'batch' => 9,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/prepaid-wallet',
    'alias' => '/api/v2/invoise_rj/prepaid-credit-wallet-auto-top-up-ledger',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'wallet_id' => 'wal_ent_01',
                        'currency' => 'USD',
                        'burn_amount_cents' => 4500,
                        'allow_overdraft' => false,
                        'auto_top_up_threshold_cents' => 2000,
                        'auto_top_up_amount_cents' => 10000,
                        'grants' => [
                            ['grant_id' => 'g_promo', 'priority' => 1, 'expires_at' => '2026-12-31', 'balance_cents' => 3000],
                            ['grant_id' => 'g_paid', 'priority' => 2, 'expires_at' => '2027-06-30', 'balance_cents' => 2500],
                        ],
];
