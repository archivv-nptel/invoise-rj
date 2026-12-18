<?php

declare(strict_types=1);

namespace Sdk\V1;

final class FrozenContractCompatibilityChecker
{
    public const FROZEN_VERSION = '1.0.0';

    public const PROTO_PACKAGE = 'invoise_rj.sdk.v1';

    /** @var list<string> */
    public const SUPPORTED_SDK_LANGUAGES = [
        'typescript',
        'python',
        'go',
        'php',
    ];

    /**
     * Returns the canonical frozen v1.0 OpenAPI/gRPC contract snapshot.
     *
     * @return array{
     *     version: string,
     *     proto_package: string,
     *     endpoints: array<string, array{
     *         method: string,
     *         path: string,
     *         grpc_method: string,
     *         request_fields: array<string, string>,
     *         response_fields: array<string, string>
     *     }>
     * }
     */
    public function frozenV1Baseline(): array
    {
        return [
            'version' => self::FROZEN_VERSION,
            'proto_package' => self::PROTO_PACKAGE,
            'endpoints' => [
                'healthz' => [
                    'method' => 'GET',
                    'path' => '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks/healthz',
                    'grpc_method' => 'invoise_rj.sdk.v1.FrozenGatewayService/Healthz',
                    'request_fields' => [],
                    'response_fields' => [
                        'status' => 'string',
                        'feature_id' => 'string',
                        'frozen_version' => 'string',
                    ],
                ],
                'issue_grant' => [
                    'method' => 'POST',
                    'path' => '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks/grants',
                    'grpc_method' => 'invoise_rj.sdk.v1.FrozenGatewayService/IssueApiKeyGrant',
                    'request_fields' => [
                        'client_name' => 'string',
                        'scopes' => 'array<string>',
                        'ttl_seconds' => 'integer',
                        'sdk_languages' => 'array<string>',
                    ],
                    'response_fields' => [
                        'grant_id' => 'string',
                        'key_prefix' => 'string',
                        'api_key_hash' => 'string',
                        'scopes' => 'array<string>',
                        'expires_at' => 'string',
                        'audit_checksum' => 'string',
                    ],
                ],
                'get_grant' => [
                    'method' => 'GET',
                    'path' => '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks/{id}',
                    'grpc_method' => 'invoise_rj.sdk.v1.FrozenGatewayService/GetApiKeyGrant',
                    'request_fields' => [
                        'id' => 'string',
                    ],
                    'response_fields' => [
                        'grant_id' => 'string',
                        'tenant_id' => 'string',
                        'status' => 'string',
                        'audit_checksum' => 'string',
                    ],
                ],
            ],
        ];
    }

    /**
     * Verifies a candidate contract against the frozen v1.0 baseline.
     * Detects removed endpoints, HTTP/gRPC signature drift, removed fields, and incompatible field type changes.
     *
     * @param array<string, mixed> $candidateContract
     * @param array<string, mixed>|null $baselineOverride
     * @return array{
     *     compatible: bool,
     *     frozen_version: string,
     *     candidate_version: string,
     *     breaking_changes: list<array{code: string, endpoint: string, field: ?string, message: string}>,
     *     additive_changes: list<array{code: string, endpoint: string, field: ?string, message: string}>,
     *     baseline_fingerprint: string,
     *     candidate_fingerprint: string
     * }
     */
    public function verifyCompatibility(array $candidateContract, ?array $baselineOverride = null): array
    {
        /** @var array<string, mixed> $baseline */
        $baseline = $baselineOverride ?? $this->frozenV1Baseline();

        $baselineEndpoints = isset($baseline['endpoints']) && is_array($baseline['endpoints'])
            ? $baseline['endpoints']
            : [];
        $candidateEndpoints = isset($candidateContract['endpoints']) && is_array($candidateContract['endpoints'])
            ? $candidateContract['endpoints']
            : [];

        $candidateVersion = isset($candidateContract['version']) && is_string($candidateContract['version'])
            ? trim($candidateContract['version'])
            : self::FROZEN_VERSION;

        $breakingChanges = [];
        $additiveChanges = [];

        foreach ($baselineEndpoints as $endpointKey => $baseSpec) {
            if (! is_string($endpointKey) || ! is_array($baseSpec)) {
                continue;
            }

            if (! array_key_exists($endpointKey, $candidateEndpoints) || ! is_array($candidateEndpoints[$endpointKey])) {
                $breakingChanges[] = [
                    'code' => 'ENDPOINT_REMOVED',
                    'endpoint' => $endpointKey,
                    'field' => null,
                    'message' => sprintf('Frozen v1.0 endpoint "%s" was removed.', $endpointKey),
                ];
                continue;
            }

            $candSpec = $candidateEndpoints[$endpointKey];

            $baseMethod = isset($baseSpec['method']) && is_string($baseSpec['method']) ? strtoupper($baseSpec['method']) : '';
            $candMethod = isset($candSpec['method']) && is_string($candSpec['method']) ? strtoupper($candSpec['method']) : '';
            if ($baseMethod !== $candMethod) {
                $breakingChanges[] = [
                    'code' => 'HTTP_METHOD_CHANGED',
                    'endpoint' => $endpointKey,
                    'field' => null,
                    'message' => sprintf('Endpoint "%s" HTTP method changed from %s to %s.', $endpointKey, $baseMethod, $candMethod),
                ];
            }

            $basePath = isset($baseSpec['path']) && is_string($baseSpec['path']) ? $baseSpec['path'] : '';
            $candPath = isset($candSpec['path']) && is_string($candSpec['path']) ? $candSpec['path'] : '';
            if ($basePath !== $candPath) {
                $breakingChanges[] = [
                    'code' => 'HTTP_PATH_CHANGED',
                    'endpoint' => $endpointKey,
                    'field' => null,
                    'message' => sprintf('Endpoint "%s" path changed from "%s" to "%s".', $endpointKey, $basePath, $candPath),
                ];
            }

            $baseGrpc = isset($baseSpec['grpc_method']) && is_string($baseSpec['grpc_method']) ? $baseSpec['grpc_method'] : '';
            $candGrpc = isset($candSpec['grpc_method']) && is_string($candSpec['grpc_method']) ? $candSpec['grpc_method'] : '';
            if ($baseGrpc !== '' && $baseGrpc !== $candGrpc) {
                $breakingChanges[] = [
                    'code' => 'GRPC_METHOD_CHANGED',
                    'endpoint' => $endpointKey,
                    'field' => null,
                    'message' => sprintf('Endpoint "%s" gRPC method changed from "%s" to "%s".', $endpointKey, $baseGrpc, $candGrpc),
                ];
            }

            foreach (['request_fields', 'response_fields'] as $section) {
                $baseFields = isset($baseSpec[$section]) && is_array($baseSpec[$section]) ? $baseSpec[$section] : [];
                $candFields = isset($candSpec[$section]) && is_array($candSpec[$section]) ? $candSpec[$section] : [];

                foreach ($baseFields as $fieldName => $baseType) {
                    if (! is_string($fieldName) || ! is_string($baseType)) {
                        continue;
                    }

                    if (! array_key_exists($fieldName, $candFields) || ! is_string($candFields[$fieldName])) {
                        $breakingChanges[] = [
                            'code' => $section === 'request_fields' ? 'REQUEST_FIELD_REMOVED' : 'RESPONSE_FIELD_REMOVED',
                            'endpoint' => $endpointKey,
                            'field' => $fieldName,
                            'message' => sprintf('Frozen v1.0 %s field "%s" on "%s" was removed.', $section, $fieldName, $endpointKey),
                        ];
                        continue;
                    }

                    $candType = $candFields[$fieldName];
                    if (! $this->isTypeCompatible($baseType, $candType)) {
                        $breakingChanges[] = [
                            'code' => 'INCOMPATIBLE_FIELD_TYPE',
                            'endpoint' => $endpointKey,
                            'field' => $fieldName,
                            'message' => sprintf(
                                'Field "%s" on "%s" (%s) changed type incompatibly from "%s" to "%s".',
                                $fieldName,
                                $endpointKey,
                                $section,
                                $baseType,
                                $candType
                            ),
                        ];
                    }
                }

                foreach ($candFields as $fieldName => $candType) {
                    if (is_string($fieldName) && ! array_key_exists($fieldName, $baseFields)) {
                        $additiveChanges[] = [
                            'code' => $section === 'request_fields' ? 'REQUEST_FIELD_ADDED' : 'RESPONSE_FIELD_ADDED',
                            'endpoint' => $endpointKey,
                            'field' => $fieldName,
                            'message' => sprintf('Optional additive %s field "%s" added on "%s".', $section, $fieldName, $endpointKey),
                        ];
                    }
                }
            }
        }

        foreach ($candidateEndpoints as $endpointKey => $candSpec) {
            if (is_string($endpointKey) && ! array_key_exists($endpointKey, $baselineEndpoints)) {
                $additiveChanges[] = [
                    'code' => 'ENDPOINT_ADDED',
                    'endpoint' => $endpointKey,
                    'field' => null,
                    'message' => sprintf('Additive endpoint "%s" introduced.', $endpointKey),
                ];
            }
        }

        return [
            'compatible' => $breakingChanges === [],
            'frozen_version' => self::FROZEN_VERSION,
            'candidate_version' => $candidateVersion,
            'breaking_changes' => $breakingChanges,
            'additive_changes' => $additiveChanges,
            'baseline_fingerprint' => ChecksumChain::payloadHash($baseline),
            'candidate_fingerprint' => ChecksumChain::payloadHash($candidateContract),
        ];
    }

    /**
     * Builds a deterministic schema-first typed client SDK descriptor manifest for requested languages.
     *
     * @param list<string> $languages
     * @return array{
     *     frozen_version: string,
     *     proto_package: string,
     *     contract_fingerprint: string,
     *     endpoint_count: int,
     *     targets: list<array{language: string, package_name: string, generator: string, transport: list<string>, version: string}>
     * }
     */
    public function buildTypedSdkManifest(array $languages = self::SUPPORTED_SDK_LANGUAGES): array
    {
        $baseline = $this->frozenV1Baseline();
        $fingerprint = ChecksumChain::payloadHash($baseline);

        $selected = [];
        foreach ($languages as $language) {
            $normalized = strtolower(trim($language));
            if ($normalized === '') {
                continue;
            }

            if (! in_array($normalized, self::SUPPORTED_SDK_LANGUAGES, true)) {
                throw DomainException::validation(
                    sprintf('Unsupported typed SDK target language: %s.', $normalized),
                    [
                        'invalid_language' => $normalized,
                        'supported_languages' => self::SUPPORTED_SDK_LANGUAGES,
                    ],
                    'UNSUPPORTED_SDK_LANGUAGE'
                );
            }

            if (! in_array($normalized, $selected, true)) {
                $selected[] = $normalized;
            }
        }

        if ($selected === []) {
            $selected = self::SUPPORTED_SDK_LANGUAGES;
        }

        $targetMetadata = [
            'typescript' => [
                'package_name' => '@invoise-rj/sdk-v1',
                'generator' => 'openapi-ts+protoc-gen-ts',
                'transport' => ['rest-json', 'grpc-web'],
            ],
            'python' => [
                'package_name' => 'invoise-rj-sdk-v1',
                'generator' => 'pydantic-v2+grpcio-tools',
                'transport' => ['rest-json', 'grpc'],
            ],
            'go' => [
                'package_name' => 'github.com/archivv-nptel/invoise-rj-sdk-go/v1',
                'generator' => 'oapi-codegen+protoc-gen-go',
                'transport' => ['rest-json', 'grpc'],
            ],
            'php' => [
                'package_name' => 'archivv-nptel/invoise-rj-sdk-v1',
                'generator' => 'psr18-typed+grpc-php',
                'transport' => ['rest-json', 'grpc'],
            ],
        ];

        $targets = [];
        foreach ($selected as $lang) {
            $meta = $targetMetadata[$lang];
            $targets[] = [
                'language' => $lang,
                'package_name' => $meta['package_name'],
                'generator' => $meta['generator'],
                'transport' => $meta['transport'],
                'version' => self::FROZEN_VERSION,
            ];
        }

        return [
            'frozen_version' => self::FROZEN_VERSION,
            'proto_package' => self::PROTO_PACKAGE,
            'contract_fingerprint' => $fingerprint,
            'endpoint_count' => count($baseline['endpoints']),
            'targets' => $targets,
        ];
    }

    private function isTypeCompatible(string $baselineType, string $candidateType): bool
    {
        $base = strtolower(trim($baselineType));
        $cand = strtolower(trim($candidateType));

        if ($base === $cand) {
            return true;
        }

        // Widening integer -> number is backwards-compatible in JSON/OpenAPI schemas.
        if ($base === 'integer' && $cand === 'number') {
            return true;
        }

        return false;
    }
}
