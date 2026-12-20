<?php

declare(strict_types=1);

return [
    'id' => 'R20-F40',
    'name' => 'Final Platform Integration',
    'batch' => 8,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/platform-integration',
    'alias' => '/api/v2/invoise_rj/final-platform-integration',
    'samplePayload' => [
                        'contract_version' => 'contracts.platform.sdk.p1_p8.v1',
                        'platform_id' => 'p1-meridian-revenue-os',
                        'participating_repos' => ['R12', 'R20', 'R22', 'R26'],
                        'zed_token' => 'zt_meridian_2026_001',
                        'credit_rollover_cents' => 9900,
                        'secondary_seat_fee_cents' => 0,
                    ],
];
