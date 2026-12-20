<?php

declare(strict_types=1);

return [
    'id' => 'R20-F45',
    'name' => 'Sovereign E-Invoicing Clearance Hub (UBL, ZATCA, GSTN)',
    'batch' => 9,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/einvoicing-clearance',
    'alias' => '/api/v2/invoise_rj/sovereign-e-invoicing-clearance-hub',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'invoice_number' => 'INV-ZATCA-2026-001',
                        'scheme' => 'sa_zatca_phase2',
                        'seller_tax_id' => '310122393500003',
                        'buyer_tax_id' => '300000000000003',
                        'currency' => 'SAR',
                        'subtotal_cents' => 100000,
                        'tax_cents' => 15000,
                        'total_cents' => 115000,
                    ],
];
