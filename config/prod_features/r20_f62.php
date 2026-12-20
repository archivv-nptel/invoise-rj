<?php

declare(strict_types=1);

return [
    'id' => 'R20-F62',
    'name' => 'Marketplace Split-Payments & Payout Ledger',
    'batch' => 13,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/marketplace-splits',
    'alias' => '/api/v2/invoise_rj/marketplace-split-payments-payout-ledger',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'payment_id' => 'pay_mkt_001',
                        'currency' => 'USD',
                        'gross_amount_cents' => 10000,
                        'splits' => [
                            ['party_id' => 'seller_a', 'share_bps' => 8000, 'tax_regime' => '1099', 'withholding_bps' => 0, 'prior_clawback_cents' => 500],
                            ['party_id' => 'platform_fee', 'share_bps' => 2000, 'tax_regime' => 'EXEMPT', 'withholding_bps' => 0, 'prior_clawback_cents' => 0],
                        ],
];
