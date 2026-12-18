<?php

declare(strict_types=1);

namespace Tests\Contract;

use PHPUnit\Framework\TestCase;
use Search\Meili\ChecksumChain;
use Search\Meili\DomainException;
use Search\Meili\R24HybridLexicalVectorSearchAdapterSchema;

final class R24HybridSearchContractTest extends TestCase
{
    public function testOpenApiSpecAndCloudEventSchemaMatchOwn07Contract(): void
    {
        $openApiPath = dirname(__DIR__, 2) . '/openapi/r20-f14-r24-hybrid-lexical-vector-search-adapter.yaml';
        $eventSchemaPath = dirname(__DIR__, 2) . '/openapi/events/com.meridian.r20.r24_hybrid_lexical_vector_search_adapter.v1.json';

        self::assertFileExists($openApiPath);
        self::assertFileExists($eventSchemaPath);

        $yaml = (string) file_get_contents($openApiPath);
        self::assertStringContainsString('OWN-07', $yaml);
        self::assertStringContainsString('contracts.search.hybrid.http.v1', $yaml);
        self::assertStringContainsString('/api/v2/invoise_rj/r24-hybrid-lexical-vector-search-adapter', $yaml);
        self::assertStringContainsString('/healthz:', $yaml);
        self::assertStringContainsString('/query:', $yaml);
        self::assertStringContainsString('/{id}:', $yaml);

        $decodedSchema = json_decode((string) file_get_contents($eventSchemaPath), true);
        self::assertIsArray($decodedSchema);
        self::assertSame('com.meridian.r20.r24_hybrid_lexical_vector_search_adapter.v1', $decodedSchema['properties']['type']['const'] ?? null);
        self::assertSame('/invoise-rj/r20-f14', $decodedSchema['properties']['source']['const'] ?? null);
        self::assertSame('OWN-07', $decodedSchema['properties']['contractid']['const'] ?? null);
        self::assertSame('contracts.search.hybrid.http.v1', $decodedSchema['properties']['contractschema']['const'] ?? null);
    }

    public function testSchemaValidatesQueryPayloadAndCloudEventEnvelope(): void
    {
        $schema = new R24HybridLexicalVectorSearchAdapterSchema();
        $checksum = (new ChecksumChain())->compute(['sample' => true]);

        $normalized = $schema->validateQueryPayload([
            'index_name' => 'invoices',
            'query' => 'quarterly tax invoice',
            'query_vector' => [0.5, 0.25, 0.75],
            'top_k' => 5,
            'rrf_k' => 60,
            'documents' => [
                [
                    'id' => 'doc-100',
                    'title' => 'Q4 Tax Invoice',
                    'text' => 'quarterly tax invoice for acme corp',
                    'vector' => [0.48, 0.22, 0.77],
                ],
            ],
        ]);

        self::assertSame('OWN-07', $normalized['contract_id']);
        self::assertSame('contracts.search.hybrid.http.v1', $normalized['contract_schema']);
        self::assertSame(5, $normalized['top_k']);
        self::assertSame(60, $normalized['rrf_k']);

        $event = $schema->buildCloudEvent('f14_contract_001', 'tenant-contract', $normalized, $checksum);
        self::assertTrue($schema->validateCloudEvent($event));

        $invalidEvent = $event;
        $invalidEvent['type'] = 'com.meridian.wrong.v1';
        self::assertFalse($schema->validateCloudEvent($invalidEvent));
    }

    public function testSchemaRejectsInvalidQueryPayload(): void
    {
        $schema = new R24HybridLexicalVectorSearchAdapterSchema();

        try {
            $schema->validateQueryPayload([
                'query' => '',
                'documents' => [],
            ]);
            self::fail('Expected validation exception for empty query.');
        } catch (DomainException $e) {
            self::assertSame(422, $e->httpStatus());
            self::assertSame('R20_F14_VALIDATION_ERROR', $e->errorCode());
        }
    }
}
