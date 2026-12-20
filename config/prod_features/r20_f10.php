<?php

declare(strict_types=1);

return [
    'id' => 'R20-F10',
    'name' => 'R38 Unified AI Router & DLP Guardrails',
    'batch' => 2,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/ai-router-dlp',
    'alias' => '/api/v2/invoise_rj/r38-unified-ai-router-dlp-guardrails',
    'samplePayload' => [
                        'contract_version' => 'contracts.ai.router.openai.v1',
                        'dlp_mode' => 'redact',
                        'prompt' => 'Summarize invoice payment terms for customer@acme.test',
                        'max_cost_per_1k_cents' => 50,
                        'max_latency_ms' => 400,
                        'min_quality_score' => 0.8,
                        'candidates' => [
                            ['model_id' => 'gemini-flash', 'cost_per_1k_cents' => 10, 'p95_latency_ms' => 180, 'quality_score' => 0.88],
                            ['model_id' => 'gemini-pro', 'cost_per_1k_cents' => 35, 'p95_latency_ms' => 320, 'quality_score' => 0.96],
                        ],
];
