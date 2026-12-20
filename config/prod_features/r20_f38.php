<?php

declare(strict_types=1);

return [
    'id' => 'R20-F38',
    'name' => 'Standalone Web Application',
    'batch' => 8,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/standalone-web',
    'alias' => '/api/v2/invoise_rj/standalone-web-application',
    'samplePayload' => [
                        'contract_version' => 'contracts.ui.webshell.npm.v1',
                        'active_route' => '/cockpit',
                        'auth_mode' => 'oidc',
                        'wcag_contrast_ratio' => 7.2,
                        'web_vitals' => ['lcp_ms' => 840, 'cls' => 0.02, 'inp_ms' => 45],
                    ],
];
