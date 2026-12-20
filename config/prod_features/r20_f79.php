<?php

declare(strict_types=1);

return [
    'id' => 'R20-F79',
    'name' => 'Open-Weight AI Model Research (Receipt/Invoice OCR, Cashflow Forecasting & Collections)',
    'batch' => 16,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/open-weight-ai-models',
    'alias' => '/api/v2/invoise_rj/open-weight-ai-model-research',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'deployment_id' => 'dep_a40_01',
                        'model_id' => 'granite-docling-v2-2b',
                        'gpu_tier' => 'balanced_a40',
                        'monthly_invoice_volume' => 100000,
                        'qwen3_guard_enabled' => true,
                    ],
];
