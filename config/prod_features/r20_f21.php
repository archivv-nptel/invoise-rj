<?php

declare(strict_types=1);

return [
    'id' => 'R20-F21',
    'name' => 'Edge Caching, Streaming & Latency Optimization',
    'batch' => 5,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/edge-cache',
    'alias' => '/api/v2/invoise_rj/edge-caching-streaming-latency-optimization',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'route_key' => 'GET:/api/v2/invoices/summary',
                        'cache_ttl_seconds' => 120,
                        'lru_capacity' => 500,
                        'baseline_p95_ms' => 220,
                        'optimized_p95_ms' => 95,
                        'requests' => [
                            ['cache_key' => 'inv_sum_q4', 'origin_ms' => 180],
                            ['cache_key' => 'inv_sum_q4', 'origin_ms' => 180],
                            ['cache_key' => 'inv_sum_q3', 'origin_ms' => 160],
                        ],
];
