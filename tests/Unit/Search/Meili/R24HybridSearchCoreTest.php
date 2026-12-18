<?php

declare(strict_types=1);

namespace Tests\Unit\Search\Meili;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Search\Meili\Bm25LexicalScorer;
use Search\Meili\ChecksumChain;
use Search\Meili\DomainException;
use Search\Meili\HybridRrfRanker;
use Search\Meili\R24HybridLexicalVectorSearchAdapterAdapter;
use Search\Meili\R24HybridLexicalVectorSearchAdapterService;
use Search\Meili\TenantAuthorizer;

final class R24HybridSearchCoreTest extends TestCase
{
    public function testBm25ScorerUsesDefaultK1AndBAndRanksMatchingDocumentsFirst(): void
    {
        $scorer = new Bm25LexicalScorer();

        self::assertSame(1.2, $scorer->k1());
        self::assertSame(0.75, $scorer->b());

        $docs = [
            ['id' => 'doc-1', 'text' => 'monthly recurring invoice payment reminder'],
            ['id' => 'doc-2', 'text' => 'overdue invoice settlement invoice dispute resolution'],
            ['id' => 'doc-3', 'text' => 'client onboarding welcome packet'],
        ];

        $ranked = $scorer->score('overdue invoice', $docs);

        self::assertCount(3, $ranked);
        self::assertSame('doc-2', $ranked[0]['id']);
        self::assertSame(1, $ranked[0]['lexical_rank']);
        self::assertGreaterThan($ranked[1]['bm25_score'], $ranked[0]['bm25_score']);
        self::assertSame('doc-3', $ranked[2]['id']);
        self::assertSame(0.0, $ranked[2]['bm25_score']);
    }

    public function testHybridRrfRankerFusesBm25AndQuantizedCosineWithStrictTenantIsolation(): void
    {
        $ranker = new HybridRrfRanker();

        $quantized = $ranker->quantizeVector([1.0, 0.5, -0.5, 0.0]);
        self::assertSame([127, 64, -64, 0], $quantized['values']);
        self::assertGreaterThan(0.99, $ranker->quantizedCosineSimilarity([1.0, 0.5, 0.0], [0.98, 0.49, 0.0]));

        $docs = [
            [
                'id' => 'inv-lexical-and-semantic',
                'tenant_id' => 'tenant-alpha',
                'title' => 'Enterprise Invoice Tax Credit',
                'text' => 'overdue enterprise invoice tax credit settlement',
                'vector' => [0.95, 0.25, 0.05, 0.01],
            ],
            [
                'id' => 'inv-semantic-only',
                'tenant_id' => 'tenant-alpha',
                'title' => 'Billing Statement',
                'text' => 'account ledger balance adjustment summary',
                'vector' => [0.99, 0.12, 0.02, 0.0],
            ],
            [
                'id' => 'inv-foreign-tenant',
                'tenant_id' => 'tenant-beta',
                'title' => 'Overdue Enterprise Invoice Tax Credit',
                'text' => 'overdue enterprise invoice tax credit secret data',
                'vector' => [1.0, 0.0, 0.0, 0.0],
            ],
        ];

        $result = $ranker->rank(
            tenantId: 'tenant-alpha',
            query: 'overdue enterprise invoice',
            documents: $docs,
            queryVector: [0.97, 0.20, 0.03, 0.0],
            topK: 5,
            rrfK: 60
        );

        self::assertSame('hybrid_rrf', $result['mode']);
        self::assertSame(2, $result['total_candidates']);
        self::assertSame(1, $result['isolated_excluded_count']);
        self::assertTrue($result['within_sla']);
        self::assertLessThan(45.0, $result['p95_latency_ms']);

        /** @var list<array<string, mixed>> $hits */
        $hits = $result['hits'];
        self::assertCount(2, $hits);
        self::assertSame('inv-lexical-and-semantic', $hits[0]['id']);
        foreach ($hits as $hit) {
            self::assertSame('tenant-alpha', $hit['tenant_id']);
            self::assertNotSame('inv-foreign-tenant', $hit['id']);
        }

        // Verify exact RRF formula 1 / (k + rank)
        $expectedTopRrf = round((1.0 / (60 + 1)) + (1.0 / (60 + 1)), 6);
        self::assertSame($expectedTopRrf, $hits[0]['rrf_score']);
    }

    public function testChecksumChainDetectsTamperingAndMaintainsGenesisLink(): void
    {
        $chain = new ChecksumChain();

        $p1 = ['id' => 'f14_1', 'status' => 'processed', 'hits' => 2];
        $c1 = $chain->compute($p1);

        $p2 = ['id' => 'f14_2', 'status' => 'degraded', 'hits' => 1];
        $c2 = $chain->compute($p2, $c1);

        self::assertSame(64, strlen($c1));
        self::assertTrue($chain->verify($p1, $c1));
        self::assertTrue($chain->verify($p2, $c2, $c1));
        self::assertTrue($chain->verifyChain([
            ['payload' => $p1, 'audit_checksum' => $c1],
            ['payload' => $p2, 'audit_checksum' => $c2],
        ]));

        $tampered = $p2;
        $tampered['hits'] = 999;
        self::assertFalse($chain->verify($tampered, $c2, $c1));
    }

    public function testTenantAuthorizerEnforcesRbacAndOwnership(): void
    {
        $authorizer = new TenantAuthorizer();

        $scopes = $authorizer->parseScopes('r20:f14:read, r20:f14:execute');
        self::assertSame(['r20:f14:read', 'r20:f14:execute'], $scopes);
        self::assertSame('tenant-1', $authorizer->authorize('tenant-1', $scopes, TenantAuthorizer::SCOPE_EXECUTE));

        try {
            $authorizer->authorize('tenant-1', ['r20:f14:read'], TenantAuthorizer::SCOPE_EXECUTE);
            self::fail('Expected forbidden exception for insufficient scope.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->httpStatus());
            self::assertSame('R20_F14_FORBIDDEN', $e->errorCode());
        }

        try {
            $authorizer->assertTenantOwnership('tenant-a', 'tenant-b');
            self::fail('Expected forbidden exception for cross-tenant ownership mismatch.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->httpStatus());
        }
    }

    public function testAdapterBlocksSsrfCrlfAndTripsCircuitBreaker(): void
    {
        $adapter = new R24HybridLexicalVectorSearchAdapterAdapter(
            standaloneMode: false,
            vectorEndpoint: 'https://search.example.com/v1/vector',
            allowedHosts: ['search.example.com'],
            failureThreshold: 2,
            transport: static function (): array {
                throw new RuntimeException('vector node down');
            }
        );

        foreach ([
            'http://search.example.com/v1/vector',
            'https://localhost/v1/vector',
            'https://169.254.169.254/latest/meta-data',
            'https://10.0.0.5/v1/vector',
            "https://search.example.com/v1\r\nX-Injected: 1",
            'https://evil.example.org/v1/vector',
        ] as $blockedUrl) {
            try {
                $adapter->validateEndpointUrl($blockedUrl);
                self::fail('Expected SSRF block for URL: ' . $blockedUrl);
            } catch (DomainException $e) {
                self::assertSame('R20_F14_SSRF_BLOCKED', $e->errorCode());
            }
        }

        try {
            $adapter->sanitizeHeaders(['X-Tenant-Id' => "tenant-1\r\nEvil: true"]);
            self::fail('Expected CRLF rejection in header.');
        } catch (DomainException $e) {
            self::assertSame(422, $e->httpStatus());
        }

        for ($i = 0; $i < 2; $i++) {
            try {
                $adapter->queryVectorBackend(['query' => 'invoice']);
            } catch (DomainException $e) {
                self::assertSame(503, $e->httpStatus());
            }
        }

        self::assertSame('open', $adapter->circuitState()['state']);
    }

    public function testServiceSyncCheckpointIdempotencyAndConflict(): void
    {
        $service = new R24HybridLexicalVectorSearchAdapterService();

        $created = $service->syncCheckpoint(
            'tenant-sync',
            [TenantAuthorizer::SCOPE_EXECUTE, TenantAuthorizer::SCOPE_READ],
            'sync-key-001',
            [
                'index_name' => 'invoices',
                'cursor' => 'lsn-00042',
                'indexed_documents' => 150,
            ]
        );

        self::assertSame(201, $created['http_status']);
        self::assertFalse($created['replayed']);
        self::assertSame('synced', $created['status']);

        $replayed = $service->syncCheckpoint(
            'tenant-sync',
            [TenantAuthorizer::SCOPE_EXECUTE],
            'sync-key-001',
            [
                'index_name' => 'invoices',
                'cursor' => 'lsn-00042',
                'indexed_documents' => 150,
            ]
        );

        self::assertSame(200, $replayed['http_status']);
        self::assertTrue($replayed['replayed']);
        self::assertSame($created['id'], $replayed['id']);

        $fetched = $service->getById('tenant-sync', [TenantAuthorizer::SCOPE_READ], (string) $created['id']);
        self::assertSame($created['audit_checksum'], $fetched['audit_checksum']);
    }
}
