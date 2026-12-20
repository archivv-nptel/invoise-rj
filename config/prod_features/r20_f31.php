<?php

declare(strict_types=1);

return [
    'id' => 'R20-F31',
    'name' => 'Air-Gapped Sovereign Docker/Helm Bundle',
    'batch' => 7,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/sovereign-bundle',
    'alias' => '/api/v2/invoise_rj/air-gapped-sovereign-docker-helm-bundle',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'cluster_id' => 'gov-eu-west-01',
                        'release_version' => '2.4.0',
                        'helm_chart_version' => '1.12.0',
                        'air_gap_enforced' => true,
                        'egress_policy' => 'deny_all',
                        'estimated_cold_boot_seconds' => 42,
                        'images' => [
                            [
                                'name' => 'invoise-rj/api',
                                'registry' => 'registry.sovereign.internal:5000',
                                'digest' => 'sha256:' . str_repeat('a', 64),
                            ],
];
