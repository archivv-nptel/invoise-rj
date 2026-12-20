<?php

declare(strict_types=1);

return [
    'id' => 'R20-F76',
    'name' => 'Real-Time Billing-to-R22 Entitlements Bus',
    'batch' => 16,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/entitlements-bus',
    'alias' => '/api/v2/invoise_rj/real-time-billing-to-r22-entitlements-bus',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'payment_event_id' => 'pay_evt_2026_01',
                        'subject_id' => 'org_meridian_42',
                        'plan_tier' => 'enterprise',
                        'entitlements' => ['ai_copilots', 'peppol_ubl', 'sox_audit'],
                        'nats_sync_healthy' => true,
                        'ttl_seconds' => 900,
                    ],
];
