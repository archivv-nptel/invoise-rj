<?php

declare(strict_types=1);

namespace Tests\Contract;

use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteSchema;
use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteService;
use CiSuite\Quality\TenantAuthorizer;
use PHPUnit\Framework\TestCase;

final class AutomatedCiSuiteContractTest extends TestCase
{
    public function testOpenApiAndCloudEventArtifactsExistAndMatchContractMetadata(): void
    {
        $repoRoot = dirname(__DIR__, 2);
        $openApiPath = $repoRoot . '/openapi/r20-f15-automated-contract-load-regression-ci-suite.yaml';
        $eventSchemaPath = $repoRoot . '/openapi/events/com.meridian.r20.automated_contract_load_regression_ci_suite.v1.json';

        self::assertFileExists($openApiPath);
        self::assertFileExists($eventSchemaPath);

        $yaml = (string) file_get_contents($openApiPath);
        self::assertStringContainsString('/api/v2/invoise_rj/automated-contract-load-regression-ci-suite', $yaml);
        self::assertStringContainsString('/healthz:', $yaml);
        self::assertStringContainsString('/run:', $yaml);
        self::assertStringContainsString('/{id}:', $yaml);
        self::assertStringContainsString('internal.core.v1', $yaml);

        $rawSchema = (string) file_get_contents($eventSchemaPath);
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($rawSchema, true, 512, JSON_THROW_ON_ERROR);

        self::assertSame('1.0', $decoded['properties']['specversion']['const'] ?? null);
        self::assertSame(
            AutomatedContractLoadRegressionCiSuiteSchema::CLOUDEVENT_SOURCE,
            $decoded['properties']['source']['const'] ?? null
        );
        self::assertSame(
            AutomatedContractLoadRegressionCiSuiteSchema::CLOUDEVENT_TYPE,
            $decoded['properties']['type']['const'] ?? null
        );
        self::assertSame(
            AutomatedContractLoadRegressionCiSuiteSchema::CONTRACT_ID,
            $decoded['properties']['contractid']['const'] ?? null
        );
        self::assertSame(
            AutomatedContractLoadRegressionCiSuiteSchema::CONTRACT_SCHEMA,
            $decoded['properties']['contractschema']['const'] ?? null
        );
    }

    public function testServiceEmitsValidCloudEvents10EnvelopeAndChainedChecksums(): void
    {
        $schema = new AutomatedContractLoadRegressionCiSuiteSchema();
        $service = new AutomatedContractLoadRegressionCiSuiteService(schema: $schema);

        $first = $service->runQualityGate(
            'tenant-contract',
            [TenantAuthorizer::SCOPE_EXECUTE, TenantAuthorizer::SCOPE_READ],
            'idem-contract-001',
            [
                'suite_name' => 'r20-f15-contract-suite',
                'git_sha' => 'abc1234',
                'fixtures' => [
                    ['name' => 'pact-verify', 'kind' => 'contract', 'duration_seconds' => 12.5, 'passed' => true],
                    ['name' => 'load-smoke', 'kind' => 'load', 'duration_seconds' => 45.0, 'passed' => true],
                ],
            ]
        );

        self::assertSame(201, $first['http_status']);
        self::assertSame('passed', $first['status']);
        self::assertIsArray($first['cloudevent']);
        self::assertTrue($schema->validateCloudEvent($first['cloudevent']));
        self::assertSame(64, strlen((string) $first['audit_checksum']));

        $second = $service->runQualityGate(
            'tenant-contract',
            [TenantAuthorizer::SCOPE_EXECUTE, TenantAuthorizer::SCOPE_READ],
            'idem-contract-002',
            [
                'suite_name' => 'r20-f15-contract-suite',
                'git_sha' => 'def5678',
                'fixtures' => [
                    ['name' => 'regression-core', 'kind' => 'regression', 'duration_seconds' => 28.0, 'passed' => true],
                ],
            ]
        );

        self::assertSame($first['audit_checksum'], $second['previous_checksum']);
        self::assertNotSame($first['audit_checksum'], $second['audit_checksum']);
        self::assertTrue($schema->validateCloudEvent($second['cloudevent']));
    }
}
