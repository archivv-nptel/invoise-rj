<?php

declare(strict_types=1);

return [
    'id' => 'R20-F78',
    'name' => 'Autonomous Margin-Leakage & Unbilled Auditor',
    'batch' => 16,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/margin-leakage-auditor',
    'alias' => '/api/v2/invoise_rj/autonomous-margin-leakage-unbilled-auditor',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'audit_run_id' => 'audit_2026_12_19',
                        'currency' => 'USD',
                        'entries' => [
                            ['account_id' => 'acct_1', 'metric_key' => 'gpu_sec', 'metered_units' => 1200, 'invoiced_units' => 1000, 'unit_price_cents' => 5, 'free_tier_units' => 0, 'is_benign_free_tier' => false],
                            ['account_id' => 'acct_free', 'metric_key' => 'gpu_sec', 'metered_units' => 50, 'invoiced_units' => 0, 'unit_price_cents' => 5, 'free_tier_units' => 100, 'is_benign_free_tier' => true],
                        ],
];
