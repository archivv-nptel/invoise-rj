<?php

declare(strict_types=1);

namespace Tests\Contract;

use PHPUnit\Framework\TestCase;

final class QuoteToR33ContractTest extends TestCase
{
    private string $repoRoot;

    protected function setUp(): void
    {
        parent::setUp();
        $this->repoRoot = dirname(__DIR__, 2);
    }

    public function testOpenApiYamlExistsAndDefinesExpectedV2Routes(): void
    {
        $path = $this->repoRoot . '/openapi/r20-f06-quote-to-r33-signature-to-invoice.yaml';
        self::assertFileExists($path);

        $content = file_get_contents($path);
        self::assertIsString($content);
        self::assertNotEmpty($content);

        self::assertStringContainsString('/api/v2/invoise_rj/quote-to-r33-signature-to-invoice', $content);
        self::assertStringContainsString('/execute:', $content);
        self::assertStringContainsString('/query:', $content);
        self::assertStringContainsString('/healthz:', $content);
        self::assertStringContainsString('/{id}/transition:', $content);
        self::assertStringContainsString('/{id}/stream:', $content);
    }

    public function testCloudEventsSchemaIsValidJsonWithExpectedEventType(): void
    {
        $path = $this->repoRoot . '/openapi/events/com.meridian.r20.quote_to_r33_signature_to_invoice.v1.json';
        self::assertFileExists($path);

        $raw = file_get_contents($path);
        self::assertIsString($raw);

        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertStringContainsString(
            'com.meridian.r20.quote_to_r33_signature_to_invoice.v1',
            $raw
        );
    }

    public function testGraphQlSdlAndTypeScriptSdkExistAndDefineExpectedTypes(): void
    {
        $graphqlPath = $this->repoRoot . '/openapi/graphql/r20_f06_quote_to_r33_signature_to_invoice.graphql';
        self::assertFileExists($graphqlPath);

        $graphqlContent = file_get_contents($graphqlPath);
        self::assertIsString($graphqlContent);
        self::assertNotEmpty($graphqlContent);
        self::assertStringContainsString('type Query', $graphqlContent);
        self::assertStringContainsString('type Mutation', $graphqlContent);
        self::assertStringContainsString('QuoteToR33', $graphqlContent);

        $tsClientPath = $this->repoRoot . '/core/quote-to-r33-signature-to-invoice/client/quote_to_r33_signature_to_invoice_client.ts';
        self::assertFileExists($tsClientPath);

        $tsContent = file_get_contents($tsClientPath);
        self::assertIsString($tsContent);
        self::assertNotEmpty($tsContent);
        self::assertStringContainsString('execute', $tsContent);
        self::assertStringContainsString('query', $tsContent);
        self::assertStringContainsString('healthz', $tsContent);
        self::assertStringContainsString('export', $tsContent);
    }
}
