<?php

declare(strict_types=1);

return [
    'id' => 'R20-F19',
    'name' => 'Zero-Friction Importer & Interactive Templates',
    'batch' => 4,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/onboarding-importer',
    'alias' => '/api/v2/invoise_rj/zero-friction-importer-interactive-templates',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'template_id' => 'saas_b2b_invoice_v1',
                        'current_step' => 'connect_source',
                        'target_step' => 'map_fields',
                        'field_mappings' => [
                            'customer_name' => 'client_name',
                            'total_amount_cents' => 'amount_cents',
                            'currency_code' => 'currency',
                        ],
];
