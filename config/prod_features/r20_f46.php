<?php

declare(strict_types=1);

return [
    'id' => 'R20-F46',
    'name' => 'Multi-Entity Consolidated Billing Tree & Eliminations',
    'batch' => 10,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/multi-entity-billing',
    'alias' => '/api/v2/invoise_rj/multi-entity-consolidated-billing-tree',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'root_entity_id' => 'ent_hq',
                        'base_currency' => 'USD',
                        'entities' => [
                            ['entity_id' => 'ent_hq', 'parent_entity_id' => null, 'tax_id' => 'US-99-1234567', 'currency' => 'USD', 'fx_rate_micros' => 1000000, 'amount_cents' => 50000],
                            ['entity_id' => 'ent_eu', 'parent_entity_id' => 'ent_hq', 'tax_id' => 'DE123456789', 'currency' => 'EUR', 'fx_rate_micros' => 1100000, 'amount_cents' => 20000],
                        ],
];
