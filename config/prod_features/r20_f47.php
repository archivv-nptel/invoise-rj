<?php

declare(strict_types=1);

return [
    'id' => 'R20-F47',
    'name' => 'Hybrid Seat + Usage + Min-Commit Pricing DSL Engine',
    'batch' => 10,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/hybrid-pricing-dsl',
    'alias' => '/api/v2/invoise_rj/hybrid-seat-usage-min-commit-pricing-dsl',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'plan_id' => 'plan_ai_ent_v2',
                        'rate_card_version' => '2026.1',
                        'currency' => 'USD',
                        'seats' => 10,
                        'seat_unit_price_cents' => 2500,
                        'usage_units' => 1500,
                        'min_commit_cents' => 50000,
                        'tiers' => [
                            ['up_to' => 1000, 'unit_price_cents' => 10],
                            ['up_to' => null, 'unit_price_cents' => 5],
                        ],
];
