<?php

declare(strict_types=1);

return [
    'id' => 'R20-F26',
    'name' => 'R25 Branded Email Edge & Inbound Reply Pipe',
    'batch' => 6,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/email-edge',
    'alias' => '/api/v2/invoise_rj/r25-branded-email-edge-inbound-reply-pipe',
    'samplePayload' => [
                        'contract_version' => 'contracts.download.rpc.v1',
                        'direction' => 'outbound',
                        'from_email' => 'billing@acme.example.com',
                        'to_email' => 'ap@customer.example.com',
                        'subject' => 'Invoice #INV-2026-0042 Ready',
                        'body_text' => 'Your monthly enterprise invoice is ready for review.',
                        'dkim_selector' => 'invoise2026',
                        'mta_sts_mode' => 'enforce',
                        'thread_id' => 'thr_inv_2026_0042',
                    ],
];
