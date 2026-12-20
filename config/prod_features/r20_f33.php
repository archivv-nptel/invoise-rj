<?php

declare(strict_types=1);

return [
    'id' => 'R20-F33',
    'name' => 'Full i18n, RTL & Regional Compliance Pack',
    'batch' => 7,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/i18n-compliance',
    'alias' => '/api/v2/invoise_rj/full-i18n-rtl-regional-compliance-pack',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'locale' => 'ar-SA',
                        'compliance_pack' => 'sa_zatca',
                        'messages' => [
                            'invoice.title' => 'فاتورة {number}',
                            'invoice.total' => 'الإجمالي {amount}',
                        ],
];
