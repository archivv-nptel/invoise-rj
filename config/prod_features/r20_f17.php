<?php

declare(strict_types=1);

return [
    'id' => 'R20-F17',
    'name' => 'Postgres/Object-Store Partitioning & Backup',
    'batch' => 4,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/storage-partitions',
    'alias' => '/api/v2/invoise_rj/postgres-object-store-partitioning-backup',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'table_name' => 'invoices',
                        'partition_month' => '2026-12',
                        'shard_count' => 16,
                        'estimated_rows' => 50000000,
                        'backup_tier' => 'glacier_instant',
                        'retention_days' => 2555,
                    ],
];
