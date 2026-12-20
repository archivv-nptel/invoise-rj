<?php

declare(strict_types=1);

return [
    'id' => 'R20-F66',
    'name' => 'AI Cash-Flow Forecast & Late-Payer Scorer',
    'batch' => 14,
    'issue' => 2,
    'endpoint' => '/api/v2/invoise_rj/cashflow-forecast',
    'alias' => '/api/v2/invoise_rj/ai-cash-flow-forecast-late-payer-scorer',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'forecast_id' => 'fc_2026_q4',
                        'currency' => 'USD',
                        'industry_prior_late_days' => 7,
                        'invoices' => [
                            ['invoice_id' => 'inv_1', 'client_id' => 'cli_a', 'amount_cents' => 250000, 'days_until_due' => 15, 'historical_avg_late_days' => 5],
                            ['invoice_id' => 'inv_2', 'client_id' => 'cli_new', 'amount_cents' => 120000, 'days_until_due' => 30, 'historical_avg_late_days' => null],
                        ],
];
