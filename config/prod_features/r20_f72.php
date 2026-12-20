<?php

declare(strict_types=1);

return [
    'id' => 'R20-F72',
    'name' => 'SOX/SOC1 Immutable Billing-Override Audit',
    'batch' => 15,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/sox-override-audit',
    'alias' => '/api/v2/invoise_rj/sox-soc1-immutable-billing-override-audit',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'override_id' => 'ovr_2026_01',
                        'invoice_id' => 'inv_ent_09',
                        'currency' => 'USD',
                        'override_amount_cents' => -15000,
                        'requester_id' => 'usr_billing_ops',
                        'approver_id' => 'usr_controller_cpa',
                        'reason_code' => 'credit_memo',
                        'break_glass_urgent' => false,
                    ],
];
