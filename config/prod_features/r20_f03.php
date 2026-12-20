<?php

declare(strict_types=1);

return [
    'id' => 'R20-F03',
    'name' => 'Recurring Subscription & Usage Dunning',
    'batch' => 1,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/dunning-sync',
    'alias' => '/api/v2/invoise_rj/recurring-subscription-usage-dunning',
    'samplePayload' => [
                        'subscription_id' => 'sub_acme_99',
                        'lamport_clock' => 1,
                        'dunning_steps' => [
                            ['step_id' => 'email_1', 'cooldown_seconds' => 3600, 'last_attempt_epoch' => 0],
                        ],
];
