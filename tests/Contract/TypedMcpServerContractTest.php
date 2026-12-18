<?php

declare(strict_types=1);

namespace Tests\Contract;

use Api\Mcp\ChecksumChain;
use Api\Mcp\TypedMcpServerToolSchemaContractSchema;
use PHPUnit\Framework\TestCase;

final class TypedMcpServerContractTest extends TestCase
{
    public function testOpenApiSpecDefinesOwn20ContractAndRequiredRoutes(): void
    {
        $specPath = dirname(__DIR__, 2) . '/openapi/r20-f12-typed-mcp-server-tool-schema-contract.yaml';
        self::assertFileExists($specPath);

        $raw = file_get_contents($specPath);
        self::assertIsString($raw);

        self::assertStringContainsString('openapi: 3.1.0', $raw);
        self::assertStringContainsString('OWN-20', $raw);
        self::assertStringContainsString('contracts.mcp.gateway.v1', $raw);
        self::assertStringContainsString('/api/v2/invoise_rj/typed-mcp-server-tool-schema-contract', $raw);
        self::assertStringContainsString('/healthz:', $raw);
        self::assertStringContainsString('/invoke:', $raw);
        self::assertStringContainsString('/{id}/approve:', $raw);
        self::assertStringContainsString('/{id}:', $raw);
        self::assertStringContainsString('X-Tenant-Id', $raw);
        self::assertStringContainsString('X-Tenant-Scopes', $raw);
        self::assertStringContainsString('Idempotency-Key', $raw);
    }

    public function testCloudEventSchemaMatchesBuilderOutput(): void
    {
        $schemaPath = dirname(__DIR__, 2) . '/openapi/events/com.meridian.r20.typed_mcp_server_tool_schema_contract.v1.json';
        self::assertFileExists($schemaPath);

        $raw = file_get_contents($schemaPath);
        self::assertIsString($raw);

        $jsonSchema = json_decode($raw, true);
        self::assertIsArray($jsonSchema);
        self::assertSame('com.meridian.r20.typed_mcp_server_tool_schema_contract.v1', $jsonSchema['title'] ?? null);

        $contractSchema = new TypedMcpServerToolSchemaContractSchema();
        $checksum = ChecksumChain::compute(['invocation_id' => 'mcp_contract_1', 'status' => 'EXECUTED']);

        $event = $contractSchema->buildCloudEvent(
            'mcp_contract_1',
            'tenant-contract',
            'EXECUTED',
            [
                'tool_name' => 'invoice.read',
                'risk_level' => 'LOW',
                'requires_hitl' => false,
                'degraded' => false,
                'policy_proxy_overhead_ms' => 0.42,
            ],
            $checksum
        );

        self::assertTrue($contractSchema->validateCloudEvent($event));

        $requiredKeys = is_array($jsonSchema['required'] ?? null) ? $jsonSchema['required'] : [];
        foreach ($requiredKeys as $requiredKey) {
            self::assertIsString($requiredKey);
            self::assertArrayHasKey($requiredKey, $event);
        }

        self::assertSame('1.0', $event['specversion']);
        self::assertSame('/invoise-rj/r20-f12', $event['source']);
        self::assertSame('com.meridian.r20.typed_mcp_server_tool_schema_contract.v1', $event['type']);
        self::assertSame('OWN-20', $event['contractid']);
        self::assertSame('contracts.mcp.gateway.v1', $event['contractversion']);
        self::assertSame($checksum, $event['auditchecksum']);
    }
}
