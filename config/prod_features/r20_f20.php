<?php

declare(strict_types=1);

return [
    'id' => 'R20-F20',
    'name' => 'Stripe/Usage Metering & Self-Serve Billing',
    'batch' => 4,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/usage-billing',
    'alias' => '/api/v2/invoise_rj/stripe-usage-metering-self-serve-billing',
    'samplePayload' => [
                        'contract_version' => 'contracts.telemetry.otel.v1',
                        'plan_tier' => 'pro',
                        'billing_window' => '2026-12',
                        'meter_events' => [
                            ['event_id' => 'evt_1', 'metric' => 'api_calls', 'quantity' => 120000],
                            ['event_id' => 'evt_2', 'metric' => 'invoices_issued', 'quantity' => 350],
                        ],
];
