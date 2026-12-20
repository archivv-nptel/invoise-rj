<?php

declare(strict_types=1);

return [
    'id' => 'R20-F67',
    'name' => 'Regional Residency & R08 PCI-Free Vault',
    'batch' => 14,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/regional-residency',
    'alias' => '/api/v2/invoise_rj/regional-residency-r08-pci-free-vault',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'vault_record_id' => 'vr_eu_001',
                        'data_region' => 'EU',
                        'target_storage_region' => 'EU',
                        'compliance_framework' => 'GDPR',
                        'pii_payload' => 'buyer-tax-id-DE123456789',
                        'contains_raw_pan' => false,
                    ],
];
