<?php

declare(strict_types=1);

return [
    'id' => 'R20-F37',
    'name' => 'Cross-Org Federated Sharing & Data Marketplace',
    'batch' => 8,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/federated-marketplace',
    'alias' => '/api/v2/invoise_rj/cross-org-federated-sharing-data-marketplace',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'partner_org_id' => 'partner-acme-corp',
                        'offered_protocols' => ['fed.v2', 'oidc-fed.v1'],
                        'share_scopes' => ['invoice.summary.read', 'payment.status.read'],
                        'ttl_seconds' => 3600,
                    ],
];
