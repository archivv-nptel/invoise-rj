<?php

declare(strict_types=1);

return [
    'id' => 'R20-F36',
    'name' => 'Active-Active Multi-Region Geo-Replication',
    'batch' => 8,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/multi-region-geo',
    'alias' => '/api/v2/invoise_rj/active-active-multi-region-geo-replication',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'home_region' => 'eu-west-1',
                        'replica_regions' => ['eu-central-1'],
                        'residency_locked' => true,
                        'measured_p95_ttfb_ms' => 34,
                        'vector_clock_epoch' => 4,
                    ],
];
