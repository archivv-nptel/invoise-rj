<?php

declare(strict_types=1);

return [
    'id' => 'R20-F11',
    'name' => 'R07 Telemetry, Error & Usage Metering Hook',
    'batch' => 3,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/telemetry-hook',
    'alias' => '/api/v2/invoise_rj/r07-telemetry-error-usage-metering-hook',
    'samplePayload' => [
                        'contract_version' => 'contracts.telemetry.otel.v1',
                        'service_name' => 'invoise-billing-api',
                        'sample_rate_bps' => 1000,
                        'latency_threshold_ms' => 500,
                        'cost_anomaly_threshold_cents' => 1000,
                        'spans' => [
                            ['trace_id' => 'tr_ok_1', 'status_code' => 200, 'latency_ms' => 45, 'cost_cents' => 2],
                            ['trace_id' => 'tr_err_1', 'status_code' => 500, 'latency_ms' => 120, 'cost_cents' => 5, 'has_error' => true],
                        ],
];
