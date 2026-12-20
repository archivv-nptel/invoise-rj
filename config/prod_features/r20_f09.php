<?php

declare(strict_types=1);

return [
    'id' => 'R20-F09',
    'name' => 'R22 Authzed ReBAC & Tenant Isolation',
    'batch' => 2,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/rebac-isolation',
    'alias' => '/api/v2/invoise_rj/r22-authzed-rebac-tenant-isolation',
    'samplePayload' => [
                        'contract_version' => 'contracts.auth.rebac.grpc.v1',
                        'subject' => 'user:alice',
                        'relation' => 'approve',
                        'object' => 'invoice:inv_901',
                        'tuples' => [
                            ['subject' => 'user:alice', 'relation' => 'member', 'object' => 'group:finance', 'tenant_id' => 'tenant_alpha'],
                            ['subject' => 'group:finance', 'relation' => 'approve', 'object' => 'invoice:inv_901', 'tenant_id' => 'tenant_alpha'],
                        ],
];
