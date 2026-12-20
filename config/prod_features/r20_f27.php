<?php

declare(strict_types=1);

return [
    'id' => 'R20-F27',
    'name' => 'SSO (SAML/OIDC), SCIM & Immutable Audit Log',
    'batch' => 6,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/sso-scim-audit',
    'alias' => '/api/v2/invoise_rj/sso-saml-oidc-scim-immutable-audit-log',
    'samplePayload' => [
                        'contract_version' => 'contracts.auth.rebac.grpc.v1',
                        'protocol' => 'oidc',
                        'idp_issuer' => 'https://idp.acme.example.com',
                        'audience' => 'invoise-rj-prod',
                        'assertion_signature_hex' => 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4',
                        'expires_at_epoch' => 1893456000,
                        'scim_groups' => [
                            ['group_id' => 'finance-ops', 'role' => 'operator', 'members' => ['alice', 'bob']],
                        ],
];
