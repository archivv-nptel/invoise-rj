<?php

declare(strict_types=1);

return [
    'id' => 'R20-F24',
    'name' => 'R01 Deterministic PDF & Branded Report Export',
    'batch' => 5,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/pdf-export',
    'alias' => '/api/v2/invoise_rj/r01-deterministic-pdf-branded-report-export',
    'samplePayload' => [
                        'contract_version' => 'contracts.pdf.render.http.v1',
                        'template_id' => 'branded_invoice_pdfa_v1',
                        'pdf_profile' => 'PDF/A-1b',
                        'brand_color' => '#0F172A',
                        'title' => 'Quarterly Revenue Statement',
                        'sections' => [
                            ['heading' => 'Summary', 'body' => 'Total invoiced: $125,000.00'],
                        ],
];
