<?php

declare(strict_types=1);

return [
    'id' => 'R20-F39',
    'name' => 'Standalone Desktop Application',
    'batch' => 8,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/standalone-desktop',
    'alias' => '/api/v2/invoise_rj/standalone-desktop-application',
    'samplePayload' => [
                        'contract_version' => 'contracts.desktop.shell.v1',
                        'device_id' => 'macbook-pro-m3-01',
                        'os_platform' => 'macos-14',
                        'last_seq' => 20,
                        'air_gapped_mode' => false,
                        'cold_launch_ms' => 920,
                        'idle_ram_mb' => 124,
                        'updater_artifact_sha256' => str_repeat('c', 64),
                        'pending_ops' => [
                            ['op_id' => 'op_21', 'entity' => 'invoice', 'seq' => 21, 'action' => 'upsert'],
                        ],
];
