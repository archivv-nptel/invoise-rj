<?php

declare(strict_types=1);

namespace Tests\Unit\Core\QuoteToR33;

use Core\QuoteToR33\ChecksumChain;
use Core\QuoteToR33\CircuitBreaker;
use Core\QuoteToR33\CostBasedQueryPlanner;
use Core\QuoteToR33\CursorPaginator;
use Core\QuoteToR33\DomainException;
use Core\QuoteToR33\ReciprocalRankFusion;
use Core\QuoteToR33\RoaringBitmapFilter;
use Core\QuoteToR33\TelemetryRingBuffer;
use PHPUnit\Framework\TestCase;

final class QuoteToR33CoreTest extends TestCase
{
    public function testCostBasedQueryPlannerPushesPredicatesAcrossFederatedSourcesWithTenMillionRowStats(): void
    {
        $planner = new CostBasedQueryPlanner();

        $plan = $planner->plan(
            [
                'tenant_id' => 'tenant-acme-01',
                'status' => 'SENT',
                'signature_status' => 'SIGNED',
                'currency' => 'USD',
                'min_amount' => 500,
                'query_text' => 'enterprise quote',
            ],
            [
                'quotes' => ['rows' => 10_000_000, 'avg_row_bytes' => 512],
                'r33_signatures' => ['rows' => 10_000_000, 'avg_row_bytes' => 384],
                'invoices' => ['rows' => 10_000_000, 'avg_row_bytes' => 640],
            ]
        );

        self::assertIsArray($plan);
        self::assertArrayHasKey('pushed_predicates', $plan);
        self::assertArrayHasKey('quotes', $plan['pushed_predicates']);
        self::assertArrayHasKey('r33_signatures', $plan['pushed_predicates']);
        self::assertArrayHasKey('invoices', $plan['pushed_predicates']);

        foreach (['quotes', 'r33_signatures', 'invoices'] as $source) {
            self::assertNotEmpty($plan['pushed_predicates'][$source]);
        }

        self::assertSame(536_870_912, $plan['memory_ceiling_bytes']);
        self::assertTrue($plan['r22_bitmap_prefilter']);
        self::assertNotEmpty($plan['plan_id']);
        self::assertNotEmpty($plan['execution_order']);
    }

    public function testExecuteWithSpillRunsInMemoryWhenUnderCeiling(): void
    {
        $planner = new CostBasedQueryPlanner(memoryCeilingBytes: 1_048_576, spillToDiskEnabled: true);

        $rows = [
            ['id' => 'doc-3', 'score' => 0.42],
            ['id' => 'doc-1', 'score' => 0.91],
            ['id' => 'doc-2', 'score' => 0.65],
        ];

        $result = $planner->executeWithSpill($rows, static fn (array $r): string => (string) $r['id'], 256);

        self::assertFalse($result['spilled']);
        self::assertSame(0, $result['spill_partitions']);
        self::assertSame(['doc-1', 'doc-2', 'doc-3'], array_column($result['records'], 'id'));
    }

    public function testExecuteWithSpillSpillsToDiskWhenExceedingSmallCeilingAndReturnsExactSortedOutput(): void
    {
        $planner = new CostBasedQueryPlanner(memoryCeilingBytes: 4096, spillToDiskEnabled: true);

        $rows = [];
        for ($i = 60; $i >= 1; $i--) {
            $rows[] = [
                'id' => sprintf('doc-%04d', $i),
                'score' => round($i / 100, 4),
            ];
        }

        $result = $planner->executeWithSpill($rows, static fn (array $r): string => (string) $r['id'], 512);

        self::assertTrue($result['spilled']);
        self::assertGreaterThanOrEqual(2, $result['spill_partitions']);
        self::assertCount(60, $result['records']);

        $expectedIds = array_map(
            static fn (int $i): string => sprintf('doc-%04d', $i),
            range(1, 60)
        );
        self::assertSame($expectedIds, array_column($result['records'], 'id'));
    }

    public function testExecuteWithSpillThrowsMemoryLimitExceededWhenSpillDisabled(): void
    {
        $planner = new CostBasedQueryPlanner(memoryCeilingBytes: 1024, spillToDiskEnabled: false);

        $rows = [];
        for ($i = 0; $i < 30; $i++) {
            $rows[] = ['id' => sprintf('doc-%04d', $i)];
        }

        $this->expectException(DomainException::class);

        try {
            $planner->executeWithSpill($rows, static fn (array $r): string => (string) $r['id'], 256);
        } catch (DomainException $e) {
            self::assertSame('R20_F06_MEMORY_CEILING_EXCEEDED', $e->errorCode());
            throw $e;
        }
    }

    public function testReciprocalRankFusionIsDeterministicWithExactScoresAndIdTieBreaking(): void
    {
        $rrf = new ReciprocalRankFusion(k: 60);

        $rankedLists = [
            'quotes' => [
                ['doc_id' => 'doc-b'],
                ['doc_id' => 'doc-a'],
                ['doc_id' => 'doc-c'],
            ],
            'r33_signatures' => [
                ['doc_id' => 'doc-a'],
                ['doc_id' => 'doc-b'],
                ['doc_id' => 'doc-d'],
            ],
        ];

        $firstRun = $rrf->fuse($rankedLists, 10);
        $secondRun = $rrf->fuse($rankedLists, 10);

        self::assertSame($firstRun, $secondRun);

        $expectedTopScore = (1.0 / 61.0) + (1.0 / 62.0);
        self::assertSame('doc-a', $firstRun[0]['doc_id']);
        self::assertSame('doc-b', $firstRun[1]['doc_id']);
        self::assertEqualsWithDelta($expectedTopScore, $firstRun[0]['rrf_score'], 1e-12);
        self::assertEqualsWithDelta($expectedTopScore, $firstRun[1]['rrf_score'], 1e-12);

        $expectedThirdScore = 1.0 / 63.0;
        self::assertSame('doc-c', $firstRun[2]['doc_id']);
        self::assertSame('doc-d', $firstRun[3]['doc_id']);
        self::assertEqualsWithDelta($expectedThirdScore, $firstRun[2]['rrf_score'], 1e-12);
        self::assertEqualsWithDelta($expectedThirdScore, $firstRun[3]['rrf_score'], 1e-12);
    }

    public function testRoaringBitmapFilterSetOperationsAndCardinality(): void
    {
        $a = RoaringBitmapFilter::fromIds([1, 2, 3, 100_000, 100_001]);
        $b = RoaringBitmapFilter::fromIds([2, 3, 4, 100_001, 200_000]);
        $c = RoaringBitmapFilter::fromIds([3, 100_001, 999_999]);

        self::assertSame(5, $a->cardinality());
        self::assertTrue($a->contains(100_000));
        self::assertFalse($a->contains(999_999));

        $intersection = $a->intersect($b);
        self::assertSame(3, $intersection->cardinality());
        self::assertTrue($intersection->contains(2));
        self::assertTrue($intersection->contains(3));
        self::assertTrue($intersection->contains(100_001));
        self::assertFalse($intersection->contains(1));

        $union = $a->union($b);
        self::assertSame(7, $union->cardinality());
        self::assertTrue($union->contains(1));
        self::assertTrue($union->contains(4));
        self::assertTrue($union->contains(200_000));

        $diff = $a->difference($b);
        self::assertSame(2, $diff->cardinality());
        self::assertTrue($diff->contains(1));
        self::assertTrue($diff->contains(100_000));
        self::assertFalse($diff->contains(2));

        $all = RoaringBitmapFilter::intersectAll([$a, $b, $c]);
        self::assertSame(2, $all->cardinality());
        self::assertTrue($all->contains(3));
        self::assertTrue($all->contains(100_001));
        self::assertFalse($all->contains(2));
    }

    public function testCursorPaginatorRoundTripTamperDetectionAndArrowFlightDescriptor(): void
    {
        $paginator = new CursorPaginator(signingSecret: 'test-signing-secret-r20-f06');

        $token = $paginator->encode([
            'offset' => 25,
            'last_doc_id' => 'doc-0025',
            'tenant_id' => 'tenant-acme-01',
        ]);

        $decoded = $paginator->decode($token);
        self::assertSame(25, $decoded['offset']);
        self::assertSame('doc-0025', $decoded['last_doc_id']);
        self::assertSame('tenant-acme-01', $decoded['tenant_id']);

        $items = array_map(
            static fn (int $i): array => ['id' => sprintf('doc-%03d', $i), 'rrf_score' => 1.0 / (60 + $i)],
            range(1, 10)
        );

        $page1 = $paginator->paginate($items, limit: 4, afterCursor: null, tenantId: 'tenant-acme-01');
        self::assertCount(4, $page1['items']);
        self::assertNotNull($page1['next_cursor']);
        self::assertTrue($page1['has_more']);
        self::assertArrayHasKey('arrow_flight_descriptor', $page1);
        self::assertNotEmpty($page1['arrow_flight_descriptor']);

        $page2 = $paginator->paginate($items, limit: 4, afterCursor: $page1['next_cursor'], tenantId: 'tenant-acme-01');
        self::assertCount(4, $page2['items']);
        self::assertSame('doc-005', $page2['items'][0]['id']);

        $tampered = substr($token, 0, -4) . 'AAAA';
        $this->expectException(DomainException::class);
        $paginator->decode($tampered);
    }

    public function testChecksumChainComputeAndTamperDetection(): void
    {
        $chain = new ChecksumChain();

        $genesis = $chain->compute(ChecksumChain::GENESIS, ['event' => 'CREATED', 'quote_id' => 'Q-100']);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $genesis);

        $second = $chain->compute($genesis, ['event' => 'SIGNED', 'signature_id' => 'SIG-200']);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $second);
        self::assertNotSame($genesis, $second);

        $validEntries = [
            ['previous_checksum' => ChecksumChain::GENESIS, 'payload' => ['event' => 'CREATED', 'quote_id' => 'Q-100'], 'checksum' => $genesis],
            ['previous_checksum' => $genesis, 'payload' => ['event' => 'SIGNED', 'signature_id' => 'SIG-200'], 'checksum' => $second],
        ];
        self::assertTrue($chain->verifyChain($validEntries));

        $tamperedEntries = $validEntries;
        $tamperedEntries[1]['payload']['signature_id'] = 'SIG-TAMPERED';
        self::assertFalse($chain->verifyChain($tamperedEntries));
    }

    public function testCircuitBreakerAndTelemetryRingBuffer(): void
    {
        $breaker = new CircuitBreaker(3, 60);
        self::assertSame('closed', $breaker->state());

        $breaker->recordFailure();
        $breaker->recordFailure();
        self::assertSame('closed', $breaker->state());
        $breaker->recordFailure();
        self::assertSame('open', $breaker->state());

        $telemetry = new TelemetryRingBuffer(16);
        $telemetry->record('query', 12.5, false);
        $telemetry->record('query', 45.0, false);
        $telemetry->record('execute', 88.0, true);

        $snap = $telemetry->snapshot();
        self::assertSame(3, $snap['count']);
        self::assertSame(1, $snap['degraded_count']);
        self::assertGreaterThan(0.0, $snap['p95_ms']);
    }
}
