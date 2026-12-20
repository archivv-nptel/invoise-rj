<?php

declare(strict_types=1);

return [
    'id' => 'R20-F25',
    'name' => 'R16 Feature Flags & Controlled Rollout SDK',
    'batch' => 5,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/feature-flags',
    'alias' => '/api/v2/invoise_rj/r16-feature-flags-controlled-rollout-sdk',
    'samplePayload' => [
                        'contract_version' => 'contracts.telemetry.otel.v1',
                        'flag_key' => 'smart_dunning_v2',
                        'subject_id' => 'acct_9821',
                        'rollout_bps' => 5000,
                        'kill_switch' => false,
                        'variants' => [
                            ['key' => 'control', 'weight_bps' => 5000],
                            ['key' => 'treatment', 'weight_bps' => 5000],
                        ],
];
