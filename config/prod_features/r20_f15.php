<?php

declare(strict_types=1);

return [
    'id' => 'R20-F15',
    'name' => 'Automated Contract, Load & Regression CI Suite',
    'batch' => 3,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/ci-quality-suite',
    'alias' => '/api/v2/invoise_rj/automated-contract-load-regression-ci-suite',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'pipeline_id' => 'ci_run_2026_01',
                        'runtime_seconds' => 142,
                        'skipped_tests' => 0,
                        'baseline_schema' => ['invoice_id' => ['type' => 'string', 'required' => true]],
                        'candidate_schema' => ['invoice_id' => ['type' => 'string', 'required' => true]],
                        'idor_probes' => [
                            ['actor_tenant' => 'tenant_beta', 'resource_tenant' => 'tenant_alpha', 'action' => 'GET', 'observed_status' => 404],
                        ],
];
