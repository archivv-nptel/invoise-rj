<?php

declare(strict_types=1);

return [
    'id' => 'R20-F73',
    'name' => 'Embedded White-Label Usage-Gauge Widgets',
    'batch' => 15,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/usage-gauge-widgets',
    'alias' => '/api/v2/invoise_rj/embedded-white-label-usage-gauge-widgets',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'widget_id' => 'wdg_api_tokens',
                        'customer_id' => 'cust_plg_42',
                        'metric_key' => 'ai_tokens_1k',
                        'used_units' => 750,
                        'quota_units' => 1000,
                        'ttl_seconds' => 900,
                        'bundle_size_kb' => 32,
                        'theme_accent_hex' => '#2563EB',
                    ],
];
