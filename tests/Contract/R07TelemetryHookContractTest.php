<?php

declare(strict_types=1);

namespace Tests\Contract;

use PHPUnit\Framework\TestCase;
use Telemetry\Otel\ChecksumChain;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookSchema;

final class R07TelemetryHookContractTest extends TestCase
{
    public function testOpenApiSpecificationContainsOwn14ContractAndRoutes(): void
    {
        $openApiPath = dirname(__DIR__, 2) . '/openapi/r20-f11-r07-telemetry-error-usage-metering-hook.yaml';
        self::assertFileExists($openApiPath);

        $contents = file_get_contents($openApiPath);
        self::assertIsString($contents);

        self::assertStringContainsString('openapi: 3.1.0', $contents);
        self::assertStringContainsString('OWN-14', $contents);
        self::assertStringContainsString('contracts.telemetry.otel.v1', $contents);
        self::assertStringContainsString('/api/v2/invoise_rj/r07-telemetry-error-usage-metering-hook', $contents);
        self::assertStringContainsString('/healthz:', $contents);
        self::assertStringContainsString('/ingest:', $contents);
        self::assertStringContainsString('/{id}:', $contents);
        self::assertStringContainsString('X-Tenant-Id', $contents);
        self::assertStringContainsString('X-Tenant-Scopes', $contents);
        self::assertStringContainsString('Idempotency-Key', $contents);
    }

    public function testCloudEventSchemaFileAndBuilderConformToOwn14Contract(): void
    {
        $schemaPath = dirname(__DIR__, 2) . '/openapi/events/com.meridian.r20.r07_telemetry_error_usage_metering_hook.v1.json';
        self::assertFileExists($schemaPath);

        $raw = file_get_contents($schemaPath);
        self::assertIsString($raw);

        $decoded = json_decode($raw, true);
        self::assertIsArray($decoded);
        self::assertSame('1.0', $decoded['properties']['specversion']['const'] ?? null);
        self::assertSame('/invoise-rj/r20-f11', $decoded['properties']['source']['const'] ?? null);
        self::assertSame(
            'com.meridian.r20.r07_telemetry_error_usage_metering_hook.v1',
            $decoded['properties']['type']['const'] ?? null
        );
        self::assertSame('OWN-14', $decoded['properties']['contractid']['const'] ?? null);
        self::assertSame('contracts.telemetry.otel.v1', $decoded['properties']['contractschema']['const'] ?? null);

        $schema = new R07TelemetryErrorUsageMeteringHookSchema();
        $checksum = (new ChecksumChain())->compute(['sample' => true]);

        $event = $schema->buildCloudEvent(
            'f11_contract_test_001',
            'tenant-contract',
            [
                'contract_id' => 'OWN-14',
                'contract_schema' => 'contracts.telemetry.otel.v1',
                'service_name' => 'invoise-core',
                'environment' => 'production',
                'degraded' => false,
                'fallback_reason' => null,
                'sampling' => [
                    'sampled_spans' => [],
                    'total_spans' => 1,
                    'retained_count' => 1,
                    'dropped_count' => 0,
                    'error_retention_rate' => 1.0,
                    'anomaly_retention_rate' => 1.0,
                ],
                'slo_window' => [
                    'window_seconds' => 300,
                    'slo' => [],
                    'usage_metering' => [],
                    'instrumentation_sla' => [],
                ],
                'delivery' => [
                    'delivered' => true,
                    'mode' => 'standalone',
                ],
            ],
            $checksum
        );

        self::assertTrue($schema->validateCloudEvent($event));

        foreach ($decoded['required'] as $requiredKey) {
            self::assertArrayHasKey($requiredKey, $event);
        }

        $tampered = $event;
        $tampered['type'] = 'com.meridian.r20.wrong_event.v1';
        self::assertFalse($schema->validateCloudEvent($tampered));
    }
}
