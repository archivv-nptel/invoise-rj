<?php

declare(strict_types=1);

return [
    'id' => 'R20-F13',
    'name' => 'R03 CloudEvents & Durable Workflow Bridge',
    'batch' => 3,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/workflow-bridge',
    'alias' => '/api/v2/invoise_rj/r03-cloudevents-durable-workflow-bridge',
    'samplePayload' => [
                        'contract_version' => 'contracts.workflow.cloudevents.v1',
                        'specversion' => '1.0',
                        'event_type' => 'com.meridian.invoice.paid.v1',
                        'source' => '/invoise-rj/billing',
                        'subject' => 'inv_2026_001',
                        'workflow_id' => 'wf_n8n_001',
                        'target_url' => 'https://workflows.example.com/hooks/invoise',
                        'event_data' => ['invoice_id' => 'inv_2026_001', 'amount_cents' => 4900],
                    ],
];
