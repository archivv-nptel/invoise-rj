<?php

declare(strict_types=1);

return [
    'id' => 'R20-F75',
    'name' => '500M+ Events/Mo Idempotent Ingest API',
    'batch' => 15,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/idempotent-ingest',
    'alias' => '/api/v2/invoise_rj/500m-events-mo-idempotent-ingest-api',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'batch_id' => 'ing_batch_001',
                        'hmac_signature' => 'replace-with-hmac-sha256-hex',
                        'events' => [
                            ['event_id' => 'ev_1', 'customer_id' => 'cust_1', 'metric_name' => 'tokens', 'quantity' => 1500],
                            ['event_id' => 'ev_2', 'customer_id' => 'cust_1', 'metric_name' => 'tokens', 'quantity' => 2500],
                        ],
];
