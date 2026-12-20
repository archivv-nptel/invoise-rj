<?php

declare(strict_types=1);

return [
    'id' => 'R20-F48',
    'name' => 'Real-Time Spend-Cap & Anomaly Webhooks',
    'batch' => 10,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/spend-cap-webhooks',
    'alias' => '/api/v2/invoise_rj/real-time-spend-cap-anomaly-webhooks',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'customer_id' => 'cust_scale_01',
                        'currency' => 'USD',
                        'spend_cents' => 85000,
                        'hard_cap_cents' => 100000,
                        'baseline_daily_cents' => 30000,
                        'soft_thresholds_pct' => [50, 80, 100],
                        'hysteresis_window_seconds' => 300,
                        'seconds_since_last_alert' => 600,
                        'webhook_url' => 'https://hooks.acme.example/billing/spend-alerts',
                    ],
];
