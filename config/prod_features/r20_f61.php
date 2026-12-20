<?php

declare(strict_types=1);

return [
    'id' => 'R20-F61',
    'name' => 'Multi-Currency FX Lock & Gain/Loss Reval',
    'batch' => 13,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/fx-lock-reval',
    'alias' => '/api/v2/invoise_rj/multi-currency-fx-lock-gain-loss-reval',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'invoice_id' => 'inv_eur_2026_61',
                        'foreign_currency' => 'EUR',
                        'base_currency' => 'USD',
                        'foreign_amount_cents' => 100000,
                        'locked_fx_rate_micros' => 1080000,
                        'reval_type' => 'realized',
                        'rate_sources' => [
                            ['source' => 'ECB', 'rate_micros' => 1100000, 'quoted_at' => 1766100000],
                            ['source' => 'FED', 'rate_micros' => 1102000, 'quoted_at' => 1766100100],
                            ['source' => 'BOE', 'rate_micros' => 1098000, 'quoted_at' => 1766100050],
                        ],
];
