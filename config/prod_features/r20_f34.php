<?php

declare(strict_types=1);

return [
    'id' => 'R20-F34',
    'name' => 'Offline-First Responsive PWA & Push Alerts',
    'batch' => 7,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/pwa-sync',
    'alias' => '/api/v2/invoise_rj/offline-first-responsive-pwa-push-alerts',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'device_id' => 'ios-pwa-001',
                        'storage_engine' => 'opfs',
                        'client_cursor' => 14,
                        'mutations' => [
                            [
                                'mutation_id' => 'mut_001',
                                'entity_type' => 'invoice',
                                'entity_id' => 'inv_42',
                                'op' => 'update',
                                'client_lamport_ts' => 15,
                            ],
];
