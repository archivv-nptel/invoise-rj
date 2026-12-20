<?php

declare(strict_types=1);

return [
    'id' => 'R20-F23',
    'name' => 'R37 Embedded Analytics & Executive Dashboards',
    'batch' => 5,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/embedded-analytics',
    'alias' => '/api/v2/invoise_rj/r37-embedded-analytics-executive-dashboards',
    'samplePayload' => [
                        'contract_version' => 'contracts.bi.embed.jwt.v1',
                        'dashboard_id' => 'exec_arr_overview',
                        'ttl_seconds' => 300,
                        'cron_schedule' => '0 8 * * 1',
                        'format' => 'pdf',
                        'rls_filters' => ['region' => 'NA', 'segment' => 'enterprise'],
                    ],
];
