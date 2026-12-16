<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use Core\QuoteToR33\CircuitBreaker;
use Core\QuoteToR33\CostBasedQueryPlanner;
use Core\QuoteToR33\CursorPaginator;
use Core\QuoteToR33\FeatureFlags;
use Core\QuoteToR33\QuoteToR33SignatureToInvoiceAdapter;
use Core\QuoteToR33\QuoteToR33SignatureToInvoiceService;
use Core\QuoteToR33\ReciprocalRankFusion;
use Core\QuoteToR33\RoaringBitmapFilter;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class QuoteToR33SlaBenchmarkTest extends TestCase
{
    public function testFiftyComplexFederatedQueriesMeetP95Under120MsSla(): void
    {
        $planner = new CostBasedQueryPlanner();
        $rrf = new ReciprocalRankFusion(k: 60);
        $paginator = new CursorPaginator(signingSecret: 'benchmark-secret-r20-f06');

        // Pre-build 100,000-ID R22 bitmaps representing quotes, signatures, and invoices.
        $quoteBitmap = RoaringBitmapFilter::fromIds(range(1, 100_000));
        $signatureBitmap = RoaringBitmapFilter::fromIds(range(25_001, 125_000));
        $invoiceBitmap = RoaringBitmapFilter::fromIds(range(50_001, 150_000));

        $rankedLists = [
            'quotes' => array_map(
                static fn (int $i): array => ['doc_id' => sprintf('doc-%06d', $i)],
                range(50_001, 50_050)
            ),
            'r33_signatures' => array_map(
                static fn (int $i): array => ['doc_id' => sprintf('doc-%06d', $i)],
                range(50_025, 50_074)
            ),
            'invoices' => array_map(
                static fn (int $i): array => ['doc_id' => sprintf('doc-%06d', $i)],
                range(50_010, 50_059)
            ),
        ];

        $latenciesMs = [];

        for ($run = 0; $run < 50; $run++) {
            $startNs = hrtime(true);

            $plan = $planner->plan(
                [
                    'tenant_id' => 'tenant-bench-01',
                    'status' => 'SENT',
                    'signature_status' => 'SIGNED',
                    'currency' => 'USD',
                ],
                [
                    'quotes' => ['rows' => 10_000_000, 'avg_row_bytes' => 512],
                    'r33_signatures' => ['rows' => 10_000_000, 'avg_row_bytes' => 384],
                    'invoices' => ['rows' => 10_000_000, 'avg_row_bytes' => 640],
                ]
            );

            $matched = RoaringBitmapFilter::intersectAll([$quoteBitmap, $signatureBitmap, $invoiceBitmap]);
            $fused = $rrf->fuse($rankedLists, 50);
            $page = $paginator->paginate($fused, limit: 20, afterCursor: null, tenantId: 'tenant-bench-01');

            $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;
            $latenciesMs[] = $elapsedMs;

            self::assertNotEmpty($plan['pushed_predicates']);
            self::assertSame(50_000, $matched->cardinality());
            self::assertCount(20, $page['items']);
        }

        sort($latenciesMs, SORT_NUMERIC);
        $p95Index = (int) ceil(0.95 * count($latenciesMs)) - 1;
        $p95Ms = $latenciesMs[$p95Index];

        self::assertLessThan(
            120.0,
            $p95Ms,
            sprintf('Federated query P95 latency %.2fms exceeded 120ms SLA', $p95Ms)
        );
    }

    public function testHard512MbMemoryCeilingConstantAndCleanSpillToDiskExecution(): void
    {
        self::assertSame(536_870_912, CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES);

        $planner = new CostBasedQueryPlanner(memoryCeilingBytes: 8192, spillToDiskEnabled: true);

        $rows = [];
        for ($i = 120; $i >= 1; $i--) {
            $rows[] = [
                'id' => sprintf('rec-%05d', $i),
                'amount_cents' => $i * 100,
            ];
        }

        $result = $planner->executeWithSpill($rows, static fn (array $r): string => (string) $r['id'], 512);

        self::assertTrue($result['spilled']);
        self::assertGreaterThanOrEqual(2, $result['spill_partitions']);
        self::assertCount(120, $result['records']);
        self::assertSame('rec-00001', $result['records'][0]['id']);
        self::assertSame('rec-00120', $result['records'][119]['id']);
    }

    public function testDegradedSes2FallbackLatencyUnder500Ms(): void
    {
        $failingAdapter = new QuoteToR33SignatureToInvoiceAdapter(
            [
                'sidecar_endpoint' => 'https://r33.meridian.example.com',
                'standalone_mode' => false,
            ],
            new CircuitBreaker(5, 60),
            static function (string $url, array $payload, array $headers): array {
                throw new RuntimeException('Simulated upstream timeout for SLA benchmark');
            }
        );

        $service = new QuoteToR33SignatureToInvoiceService(
            adapter: $failingAdapter,
            flags: new FeatureFlags(['r20_f06_offline_fallback' => true])
        );

        $startNs = hrtime(true);
        $result = $service->execute(
            tenantId: 'tenant-bench-ses2',
            idempotencyKey: 'idem-bench-ses2-' . bin2hex(random_bytes(4)),
            payload: [
                'quote_id' => 'Q-BENCH-SES2',
                'client_id' => 'CLIENT-BENCH-01',
                'r33_signer_email' => 'bench@acme.example.com',
                'currency' => 'USD',
                'line_items' => [
                    ['description' => 'Enterprise License', 'quantity' => 1, 'unit_price' => 500.00],
                ],
                'correlation_id' => 'corr-bench-ses2',
            ],
            scopes: ['r20:f06:execute', 'r20:f06:query']
        );
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

        self::assertTrue((bool) ($result['degraded'] ?? false));
        self::assertSame('DEGRADED_FALLBACK', $result['record']['status'] ?? null);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $result['error_code'] ?? null);
        self::assertLessThan(
            500.0,
            $elapsedMs,
            sprintf('Degraded [SES-2] fallback took %.2fms, expected < 500ms', $elapsedMs)
        );
    }
}
