<?php

declare(strict_types=1);

return [
    'id' => 'R20-F54',
    'name' => 'Enterprise Client PO & Dispute Portal',
    'batch' => 11,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/client-po-dispute-portal',
    'alias' => '/api/v2/invoise_rj/enterprise-client-po-dispute-portal',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'invoice_id' => 'inv_b2b_774',
                        'portal_scope' => 'po_upload',
                        'magic_link_expires_at' => 1900000000,
                        'invoice_total_cents' => 120000,
                        'currency' => 'USD',
                        'po_number' => 'PO-ACME-2026-09',
                    ],
];
