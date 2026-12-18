<?php

declare(strict_types=1);

namespace Tests\Contract;

use Ai\Router\ChecksumChain;
use Ai\Router\R38UnifiedAiRouterDlpGuardrailsSchema;
use PHPUnit\Framework\TestCase;

final class R38UnifiedAiRouterContractTest extends TestCase
{
    public function testOpenApiYamlDefinesOwn04ContractAndRequiredPaths(): void
    {
        $yamlPath = dirname(__DIR__, 2) . '/openapi/r20-f10-r38-unified-ai-router-dlp-guardrails.yaml';
        self::assertFileExists($yamlPath);

        $raw = file_get_contents($yamlPath);
        self::assertIsString($raw);

        self::assertStringContainsString('openapi: 3.0.3', $raw);
        self::assertStringContainsString('x-contract-id: OWN-04', $raw);
        self::assertStringContainsString('x-contract-schema: contracts.ai.router.openai.v1', $raw);
        self::assertStringContainsString('x-cloudevent-type: com.meridian.r20.r38_unified_ai_router_dlp_guardrails.v1', $raw);
        self::assertStringContainsString('x-cloudevent-source: /invoise-rj/r20-f10', $raw);

        $basePath = R38UnifiedAiRouterDlpGuardrailsSchema::API_BASE_PATH;
        self::assertStringContainsString($basePath . '/healthz:', $raw);
        self::assertStringContainsString($basePath . '/route:', $raw);
        self::assertStringContainsString($basePath . '/{id}:', $raw);
        self::assertStringContainsString('X-Tenant-Id', $raw);
        self::assertStringContainsString('X-Tenant-Scopes', $raw);
        self::assertStringContainsString('Idempotency-Key', $raw);

        if (class_exists(\Symfony\Component\Yaml\Yaml::class)) {
            $parsed = \Symfony\Component\Yaml\Yaml::parseFile($yamlPath);
            self::assertIsArray($parsed);
            self::assertSame('OWN-04', $parsed['info']['x-contract-id'] ?? null);
            self::assertArrayHasKey($basePath . '/healthz', $parsed['paths'] ?? []);
            self::assertArrayHasKey($basePath . '/route', $parsed['paths'] ?? []);
            self::assertArrayHasKey($basePath . '/{id}', $parsed['paths'] ?? []);
        }
    }

    public function testCloudEventsJsonSchemaMatchesRuntimeEnvelope(): void
    {
        $schemaPath = dirname(__DIR__, 2) . '/openapi/events/com.meridian.r20.r38_unified_ai_router_dlp_guardrails.v1.json';
        self::assertFileExists($schemaPath);

        $raw = file_get_contents($schemaPath);
        self::assertIsString($raw);

        $decoded = json_decode($raw, true);
        self::assertIsArray($decoded);

        self::assertSame('1.0', $decoded['properties']['specversion']['const'] ?? null);
        self::assertSame('/invoise-rj/r20-f10', $decoded['properties']['source']['const'] ?? null);
        self::assertSame(
            'com.meridian.r20.r38_unified_ai_router_dlp_guardrails.v1',
            $decoded['properties']['type']['const'] ?? null
        );
        self::assertSame(
            'contracts.ai.router.openai.v1',
            $decoded['properties']['dataschema']['const'] ?? null
        );
        self::assertSame(
            R38UnifiedAiRouterDlpGuardrailsSchema::VALID_STATES,
            $decoded['properties']['data']['properties']['status']['enum'] ?? null
        );

        $schema = new R38UnifiedAiRouterDlpGuardrailsSchema();
        $checksum = (new ChecksumChain())->computeChainChecksum(['sample' => true]);
        $event = $schema->buildCloudEvent(
            'r20f10_contract_test_01',
            'tenant-alpha',
            R38UnifiedAiRouterDlpGuardrailsSchema::STATE_ROUTED,
            $checksum,
            [
                'selected_model' => 'gemini-2.5-flash',
                'dlp_findings_count' => 0,
                'dlp_blocked' => false,
                'degraded_fallback' => false,
            ]
        );

        /** @var list<string> $requiredTop */
        $requiredTop = is_array($decoded['required'] ?? null) ? $decoded['required'] : [];
        foreach ($requiredTop as $field) {
            self::assertArrayHasKey($field, $event);
        }

        self::assertSame('1.0', $event['specversion']);
        self::assertSame('/invoise-rj/r20-f10', $event['source']);
        self::assertSame('com.meridian.r20.r38_unified_ai_router_dlp_guardrails.v1', $event['type']);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $event['auditchecksum']);
    }
}
