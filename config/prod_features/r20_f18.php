<?php

declare(strict_types=1);

return [
    'id' => 'R20-F18',
    'name' => 'R08 Zero-Knowledge E2EE Sensitive Vault Mode',
    'batch' => 4,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/e2ee-vault',
    'alias' => '/api/v2/invoise_rj/r08-zero-knowledge-e2ee-sensitive-vault-mode',
    'samplePayload' => [
                        'contract_version' => 'contracts.auth.rebac.grpc.v1',
                        'vault_key_id' => 'vault_primary_v1',
                        'secret_name' => 'tax_certificate_pin',
                        'plaintext_secret' => 'replace-with-sensitive-secret',
                        'subject' => 'user:alice',
                        'relation' => 'viewer',
                        'object' => 'vault:tax_certificate_pin',
                        'tuples' => [
                            ['object' => 'vault:tax_certificate_pin', 'relation' => 'viewer', 'subject' => 'user:alice'],
                        ],
];
