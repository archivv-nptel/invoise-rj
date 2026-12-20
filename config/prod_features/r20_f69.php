<?php

declare(strict_types=1);

return [
    'id' => 'R20-F69',
    'name' => 'Enterprise AP-Portal Submission (Ariba/Coupa)',
    'batch' => 14,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/ap-portal-submission',
    'alias' => '/api/v2/invoise_rj/enterprise-ap-portal-submission-ariba-coupa',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'invoice_id' => 'inv_f500_01',
                        'portal_network' => 'ariba',
                        'protocol' => 'cxml',
                        'po_number' => 'PO-2026-88412',
                        'currency' => 'USD',
                        'invoice_amount_cents' => 450000,
                        'po_remaining_cents' => 600000,
                        'vendor_network_id' => 'AN01498877',
                        'portal_schema_changed' => false,
                    ],
];
