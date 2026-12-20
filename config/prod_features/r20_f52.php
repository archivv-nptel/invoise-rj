<?php

declare(strict_types=1);

return [
    'id' => 'R20-F52',
    'name' => 'Zero-Take-Rate Multi-PSP Orchestrator',
    'batch' => 11,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/multi-psp-orchestrator',
    'alias' => '/api/v2/invoise_rj/zero-take-rate-multi-psp-orchestrator',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'payment_intent_id' => 'pi_multi_001',
                        'currency' => 'USD',
                        'amount_cents' => 250000,
                        'network_token_id' => 'ntok_vault_998811',
                        'psps' => [
                            ['psp' => 'stripe', 'healthy' => true, 'auth_rate_bps' => 9420, 'fee_bps' => 290, 'supported_currencies' => ['USD', 'EUR']],
                            ['psp' => 'adyen', 'healthy' => true, 'auth_rate_bps' => 9680, 'fee_bps' => 240, 'supported_currencies' => ['USD', 'EUR']],
                        ],
];
