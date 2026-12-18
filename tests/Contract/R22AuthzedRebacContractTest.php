<?php

declare(strict_types=1);

namespace Tests\Contract;

use Auth\Rebac\R22AuthzedRebacTenantIsolationSchema;
use PHPUnit\Framework\TestCase;

final class R22AuthzedRebacContractTest extends TestCase
{
    public function testOpenApiSpecificationMatchesOwn19ContractAndRoutes(): void
    {
        $openApiPath = dirname(__DIR__, 2) . '/openapi/r20-f09-r22-authzed-rebac-tenant-isolation.yaml';
        self::assertFileExists($openApiPath);

        $yaml = file_get_contents($openApiPath);
        self::assertIsString($yaml);

        self::assertStringContainsString('openapi: 3.1.0', $yaml);
        self::assertStringContainsString('x-feature-id: R20-F09', $yaml);
        self::assertStringContainsString('x-contract-id: OWN-19', $yaml);
        self::assertStringContainsString('x-contract-package: contracts.auth.rebac.grpc.v1', $yaml);
        self::assertStringContainsString(
            'url: ' . R22AuthzedRebacTenantIsolationSchema::API_BASE_PATH,
            $yaml,
        );

        foreach (['/healthz:', '/check:', '/outbox/replay:', '/{id}:'] as $path) {
            self::assertStringContainsString($path, $yaml);
        }

        foreach (['X-Tenant-Id', 'X-Tenant-Scopes', 'Idempotency-Key'] as $header) {
            self::assertStringContainsString($header, $yaml);
        }

        foreach (R22AuthzedRebacTenantIsolationSchema::VALID_STATES as $state) {
            self::assertStringContainsString('- ' . $state, $yaml);
        }
    }

    public function testCloudEventJsonSchemaMatchesCloudEvents10Contract(): void
    {
        $schemaPath = dirname(__DIR__, 2) . '/openapi/events/com.meridian.r20.r22_authzed_rebac_tenant_isolation.v1.json';
        self::assertFileExists($schemaPath);

        $raw = file_get_contents($schemaPath);
        self::assertIsString($raw);

        $decoded = json_decode($raw, true);
        self::assertIsArray($decoded);

        $properties = $decoded['properties'] ?? null;
        self::assertIsArray($properties);

        self::assertSame('1.0', $properties['specversion']['const'] ?? null);
        self::assertSame(
            R22AuthzedRebacTenantIsolationSchema::EVENT_TYPE,
            $properties['type']['const'] ?? null,
        );
        self::assertSame(
            R22AuthzedRebacTenantIsolationSchema::EVENT_SOURCE,
            $properties['source']['const'] ?? null,
        );
        self::assertSame(
            R22AuthzedRebacTenantIsolationSchema::CONTRACT_ID,
            $properties['contract']['const'] ?? null,
        );
        self::assertSame(
            R22AuthzedRebacTenantIsolationSchema::CONTRACT_PACKAGE,
            $properties['contractpackage']['const'] ?? null,
        );
        self::assertSame('^[a-f0-9]{64}$', $properties['auditchecksum']['pattern'] ?? null);
        self::assertSame(
            R22AuthzedRebacTenantIsolationSchema::VALID_STATES,
            $properties['status']['enum'] ?? null,
        );
    }

    public function testRoutesFileAlignsWithOpenApiBasePathAndEndpoints(): void
    {
        $routesPath = dirname(__DIR__, 2) . '/routes/r20_f09.php';
        self::assertFileExists($routesPath);

        $contents = file_get_contents($routesPath);
        self::assertIsString($contents);

        self::assertStringContainsString('api/v2/invoise_rj/r22-authzed-rebac-tenant-isolation', $contents);
        self::assertStringContainsString("'/healthz'", $contents);
        self::assertStringContainsString("'/check'", $contents);
        self::assertStringContainsString("'/outbox/replay'", $contents);
        self::assertStringContainsString("'/{id}'", $contents);
    }
}
