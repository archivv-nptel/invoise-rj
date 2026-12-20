<?php

declare(strict_types=1);

return [
    'id' => 'R20-F32',
    'name' => 'Sandboxed Plugin & Marketplace Hook Runtime',
    'batch' => 7,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/plugin-runtime',
    'alias' => '/api/v2/invoise_rj/sandboxed-plugin-marketplace-hook-runtime',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'plugin_id' => 'acme.gst-validator',
                        'version' => '1.3.2',
                        'hook_point' => 'invoice.before_finalize',
                        'requested_capabilities' => ['invoice.read', 'tax.quote'],
                        'cpu_quota_ms' => 120,
                        'memory_quota_mb' => 64,
                        'bundle_sha256' => str_repeat('b', 64),
                        'hook_input' => ['invoice_number' => 'INV-2026-1001'],
                    ],
];
