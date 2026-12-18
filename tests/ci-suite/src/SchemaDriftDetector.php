<?php

declare(strict_types=1);

namespace CiSuite\Quality;

final class SchemaDriftDetector
{
    /**
     * Type hierarchy for detecting narrowing (e.g., number -> integer is narrowing,
     * string -> integer is incompatible, nullable -> non-nullable is narrowing).
     *
     * @var array<string, list<string>>
     */
    private const SAFE_WIDENING_TRANSITIONS = [
        'integer' => ['number'],
    ];

    /**
     * Compares baseline and candidate OpenAPI/Pact contract schemas and flags
     * breaking removals, type narrowing, required field additions, and constraint tightening.
     *
     * @param array<string, mixed> $baseline
     * @param array<string, mixed> $candidate
     * @return array{
     *     drift_status: string,
     *     has_breaking_drift: bool,
     *     breaking_count: int,
     *     non_breaking_count: int,
     *     breaking_changes: list<array{code: string, path: string, message: string}>,
     *     non_breaking_changes: list<array{code: string, path: string, message: string}>
     * }
     */
    public function compare(array $baseline, array $candidate): array
    {
        $breaking = [];
        $nonBreaking = [];

        $baselineEndpoints = is_array($baseline['endpoints'] ?? null) ? $baseline['endpoints'] : [];
        $candidateEndpoints = is_array($candidate['endpoints'] ?? null) ? $candidate['endpoints'] : [];

        $this->compareEndpoints($baselineEndpoints, $candidateEndpoints, $breaking, $nonBreaking);

        $baselineSchemas = is_array($baseline['schemas'] ?? null) ? $baseline['schemas'] : [];
        $candidateSchemas = is_array($candidate['schemas'] ?? null) ? $candidate['schemas'] : [];

        $this->compareNamedSchemas($baselineSchemas, $candidateSchemas, $breaking, $nonBreaking);

        $hasBreaking = count($breaking) > 0;

        return [
            'drift_status' => $hasBreaking ? 'fail' : 'pass',
            'has_breaking_drift' => $hasBreaking,
            'breaking_count' => count($breaking),
            'non_breaking_count' => count($nonBreaking),
            'breaking_changes' => $breaking,
            'non_breaking_changes' => $nonBreaking,
        ];
    }

    /**
     * @param array<int|string, mixed> $baselineEndpoints
     * @param array<int|string, mixed> $candidateEndpoints
     * @param list<array{code: string, path: string, message: string}> $breaking
     * @param list<array{code: string, path: string, message: string}> $nonBreaking
     */
    private function compareEndpoints(
        array $baselineEndpoints,
        array $candidateEndpoints,
        array &$breaking,
        array &$nonBreaking
    ): void {
        foreach ($baselineEndpoints as $endpointPath => $baselineMethods) {
            $pathKey = (string) $endpointPath;
            if (!array_key_exists($pathKey, $candidateEndpoints) || !is_array($candidateEndpoints[$pathKey])) {
                $breaking[] = [
                    'code' => 'ENDPOINT_REMOVED',
                    'path' => 'endpoints.' . $pathKey,
                    'message' => sprintf('Endpoint "%s" was removed in candidate contract.', $pathKey),
                ];
                continue;
            }

            if (!is_array($baselineMethods)) {
                continue;
            }

            $candidateMethods = $candidateEndpoints[$pathKey];
            foreach ($baselineMethods as $method => $baselineOp) {
                $methodKey = strtoupper((string) $method);
                $matchedCandidateOp = $this->findMethodOperation($candidateMethods, $methodKey);

                if ($matchedCandidateOp === null) {
                    $breaking[] = [
                        'code' => 'METHOD_REMOVED',
                        'path' => 'endpoints.' . $pathKey . '.' . $methodKey,
                        'message' => sprintf('HTTP method %s on "%s" was removed.', $methodKey, $pathKey),
                    ];
                    continue;
                }

                if (!is_array($baselineOp)) {
                    continue;
                }

                $baseReq = is_array($baselineOp['request'] ?? null) ? $baselineOp['request'] : [];
                $candReq = is_array($matchedCandidateOp['request'] ?? null) ? $matchedCandidateOp['request'] : [];
                $this->compareSchemaNode(
                    $baseReq,
                    $candReq,
                    'endpoints.' . $pathKey . '.' . $methodKey . '.request',
                    true,
                    $breaking,
                    $nonBreaking
                );

                $baseRes = is_array($baselineOp['response'] ?? null) ? $baselineOp['response'] : [];
                $candRes = is_array($matchedCandidateOp['response'] ?? null) ? $matchedCandidateOp['response'] : [];
                $this->compareSchemaNode(
                    $baseRes,
                    $candRes,
                    'endpoints.' . $pathKey . '.' . $methodKey . '.response',
                    false,
                    $breaking,
                    $nonBreaking
                );
            }

            foreach ($candidateMethods as $method => $unused) {
                $methodKey = strtoupper((string) $method);
                if ($this->findMethodOperation($baselineMethods, $methodKey) === null) {
                    $nonBreaking[] = [
                        'code' => 'METHOD_ADDED',
                        'path' => 'endpoints.' . $pathKey . '.' . $methodKey,
                        'message' => sprintf('HTTP method %s on "%s" was added.', $methodKey, $pathKey),
                    ];
                }
            }
        }

        foreach ($candidateEndpoints as $endpointPath => $unused) {
            $pathKey = (string) $endpointPath;
            if (!array_key_exists($pathKey, $baselineEndpoints)) {
                $nonBreaking[] = [
                    'code' => 'ENDPOINT_ADDED',
                    'path' => 'endpoints.' . $pathKey,
                    'message' => sprintf('Endpoint "%s" was added in candidate contract.', $pathKey),
                ];
            }
        }
    }

    /**
     * @param array<int|string, mixed> $baselineSchemas
     * @param array<int|string, mixed> $candidateSchemas
     * @param list<array{code: string, path: string, message: string}> $breaking
     * @param list<array{code: string, path: string, message: string}> $nonBreaking
     */
    private function compareNamedSchemas(
        array $baselineSchemas,
        array $candidateSchemas,
        array &$breaking,
        array &$nonBreaking
    ): void {
        foreach ($baselineSchemas as $schemaName => $baselineDef) {
            $name = (string) $schemaName;
            if (!array_key_exists($name, $candidateSchemas) || !is_array($candidateSchemas[$name])) {
                $breaking[] = [
                    'code' => 'SCHEMA_REMOVED',
                    'path' => 'schemas.' . $name,
                    'message' => sprintf('Schema "%s" was removed in candidate contract.', $name),
                ];
                continue;
            }

            if (!is_array($baselineDef)) {
                continue;
            }

            $this->compareSchemaNode(
                $baselineDef,
                $candidateSchemas[$name],
                'schemas.' . $name,
                false,
                $breaking,
                $nonBreaking
            );
        }

        foreach ($candidateSchemas as $schemaName => $unused) {
            $name = (string) $schemaName;
            if (!array_key_exists($name, $baselineSchemas)) {
                $nonBreaking[] = [
                    'code' => 'SCHEMA_ADDED',
                    'path' => 'schemas.' . $name,
                    'message' => sprintf('Schema "%s" was added in candidate contract.', $name),
                ];
            }
        }
    }

    /**
     * @param array<int|string, mixed> $baselineNode
     * @param array<int|string, mixed> $candidateNode
     * @param list<array{code: string, path: string, message: string}> $breaking
     * @param list<array{code: string, path: string, message: string}> $nonBreaking
     */
    private function compareSchemaNode(
        array $baselineNode,
        array $candidateNode,
        string $path,
        bool $isRequestContext,
        array &$breaking,
        array &$nonBreaking
    ): void {
        $baseType = is_string($baselineNode['type'] ?? null) ? strtolower(trim($baselineNode['type'])) : null;
        $candType = is_string($candidateNode['type'] ?? null) ? strtolower(trim($candidateNode['type'])) : null;

        if ($baseType !== null && $candType !== null && $baseType !== $candType) {
            $allowedWidenings = self::SAFE_WIDENING_TRANSITIONS[$baseType] ?? [];
            if ($isRequestContext && in_array($candType, $allowedWidenings, true)) {
                $nonBreaking[] = [
                    'code' => 'TYPE_WIDENED',
                    'path' => $path,
                    'message' => sprintf('Type widened from "%s" to "%s".', $baseType, $candType),
                ];
            } else {
                $breaking[] = [
                    'code' => 'TYPE_NARROWED',
                    'path' => $path,
                    'message' => sprintf('Type changed incompatibly from "%s" to "%s".', $baseType, $candType),
                ];
            }
        }

        $baseNullable = ($baselineNode['nullable'] ?? false) === true;
        $candNullable = ($candidateNode['nullable'] ?? false) === true;
        if ($baseNullable && !$candNullable && $isRequestContext) {
            $breaking[] = [
                'code' => 'NULLABLE_REMOVED',
                'path' => $path,
                'message' => 'Nullable allowance removed from request field.',
            ];
        } elseif (!$baseNullable && $candNullable && !$isRequestContext) {
            $breaking[] = [
                'code' => 'RESPONSE_BECAME_NULLABLE',
                'path' => $path,
                'message' => 'Response field widened to nullable, potentially breaking strict consumers.',
            ];
        }

        if (is_array($baselineNode['enum'] ?? null) && is_array($candidateNode['enum'] ?? null)) {
            $candEnum = $candidateNode['enum'];
            foreach ($baselineNode['enum'] as $enumVal) {
                if (!in_array($enumVal, $candEnum, true)) {
                    $breaking[] = [
                        'code' => 'ENUM_VALUE_REMOVED',
                        'path' => $path,
                        'message' => sprintf('Enum value "%s" was removed.', (string) $enumVal),
                    ];
                }
            }
        }

        if (
            $isRequestContext
            && is_numeric($baselineNode['max_length'] ?? null)
            && is_numeric($candidateNode['max_length'] ?? null)
            && (int) $candidateNode['max_length'] < (int) $baselineNode['max_length']
        ) {
            $breaking[] = [
                'code' => 'CONSTRAINT_TIGHTENED',
                'path' => $path,
                'message' => sprintf(
                    'Request max_length tightened from %d to %d.',
                    (int) $baselineNode['max_length'],
                    (int) $candidateNode['max_length']
                ),
            ];
        }

        $baseProps = is_array($baselineNode['properties'] ?? null) ? $baselineNode['properties'] : [];
        $candProps = is_array($candidateNode['properties'] ?? null) ? $candidateNode['properties'] : [];

        $baseRequired = $this->extractStringList($baselineNode['required'] ?? []);
        $candRequired = $this->extractStringList($candidateNode['required'] ?? []);

        if ($isRequestContext) {
            foreach ($candRequired as $reqField) {
                if (!in_array($reqField, $baseRequired, true)) {
                    $breaking[] = [
                        'code' => 'REQUIRED_FIELD_ADDED',
                        'path' => $path . '.' . $reqField,
                        'message' => sprintf('New required request field "%s" breaks existing clients.', $reqField),
                    ];
                }
            }
        } else {
            foreach ($baseRequired as $reqField) {
                if (!in_array($reqField, $candRequired, true)) {
                    $breaking[] = [
                        'code' => 'REQUIRED_RESPONSE_FIELD_DROPPED',
                        'path' => $path . '.' . $reqField,
                        'message' => sprintf('Required response field "%s" is no longer guaranteed.', $reqField),
                    ];
                }
            }
        }

        foreach ($baseProps as $propName => $basePropDef) {
            $propKey = (string) $propName;
            if (!array_key_exists($propKey, $candProps) || !is_array($candProps[$propKey])) {
                $breaking[] = [
                    'code' => 'FIELD_REMOVED',
                    'path' => $path . '.' . $propKey,
                    'message' => sprintf('Field "%s" was removed from schema.', $propKey),
                ];
                continue;
            }

            if (is_array($basePropDef)) {
                $this->compareSchemaNode(
                    $basePropDef,
                    $candProps[$propKey],
                    $path . '.' . $propKey,
                    $isRequestContext,
                    $breaking,
                    $nonBreaking
                );
            }
        }

        foreach ($candProps as $propName => $unused) {
            $propKey = (string) $propName;
            if (!array_key_exists($propKey, $baseProps)) {
                $nonBreaking[] = [
                    'code' => 'FIELD_ADDED',
                    'path' => $path . '.' . $propKey,
                    'message' => sprintf('Optional field "%s" was added.', $propKey),
                ];
            }
        }
    }

    /**
     * @param array<int|string, mixed> $methods
     * @return array<string, mixed>|null
     */
    private function findMethodOperation(array $methods, string $upperMethod): ?array
    {
        foreach ($methods as $key => $value) {
            if (strtoupper((string) $key) === $upperMethod && is_array($value)) {
                return $value;
            }
        }

        return null;
    }

    /**
     * @param mixed $raw
     * @return list<string>
     */
    private function extractStringList(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }

        $result = [];
        foreach ($raw as $item) {
            if (is_string($item) && trim($item) !== '') {
                $result[] = trim($item);
            }
        }

        return $result;
    }
}
