<?php

declare(strict_types=1);

return [
    'id' => 'R20-F58',
    'name' => 'Late-Arriving Usage Backfill & Dedup Engine',
    'batch' => 12,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/usage-backfill-dedup',
    'alias' => '/api/v2/invoise_rj/late-arriving-usage-backfill-dedup-engine',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'subscription_id' => 'sub_ai_01',
                        'billing_period_start' => 1764547200,
                        'billing_period_end' => 1767225599,
                        'period_closed' => false,
                        'currency' => 'USD',
                        'events' => [
                            ['event_idempotency_key' => 'ev_101', 'occurred_at' => 1765000000, 'units' => 100, 'unit_price_cents' => 5],
                            ['event_idempotency_key' => 'ev_101', 'occurred_at' => 1765000000, 'units' => 100, 'unit_price_cents' => 5],
                        ],
];
