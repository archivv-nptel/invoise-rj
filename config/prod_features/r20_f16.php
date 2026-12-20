<?php

declare(strict_types=1);

return [
    'id' => 'R20-F16',
    'name' => 'Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs',
    'batch' => 4,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/sdk-v1',
    'alias' => '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks',
    'samplePayload' => [
                        'contract_version' => 'internal.core.v1',
                        'sdk_target' => 'typescript',
                        'api_version' => '1.0.0',
                        'key_label' => 'ci-sdk-client',
                        'scopes' => ['billing:read', 'billing:write'],
                        'raw_api_key' => 'inv_live_example_key_material_0001',
                        'openapi_digest' => hash('sha256', 'openapi-v1.0.0'),
                    ],
];
