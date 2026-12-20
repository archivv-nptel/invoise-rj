<?php

declare(strict_types=1);

return [
    'id' => 'R20-F41',
    'name' => 'ClickHouse SQL Billable Metrics Engine',
    'batch' => 9,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/billable-metrics-sql',
    'alias' => '/api/v2/invoise_rj/clickhouse-sql-billable-metrics-engine',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'metric_code' => 'ai_tokens_sum',
                        'aggregation' => 'SUM',
                        'sql_expression' => 'SELECT customer_id, SUM(value) FROM usage_events GROUP BY customer_id',
                        'events' => [
                            ['event_id' => 'ev_1', 'customer_id' => 'cust_1', 'value' => 1500],
                            ['event_id' => 'ev_2', 'customer_id' => 'cust_1', 'value' => 2500],
                        ],
];
