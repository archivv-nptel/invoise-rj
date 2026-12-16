<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use Core\MultiCurrency\DeterministicMemoCache;
use Core\MultiCurrency\FxAndTaxEngine;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstAdapter;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstSchema;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstService;
use Core\MultiCurrency\ZeroCopyBatchPipeline;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class MultiCurrencyTaxSlaBenchmarkTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->artisan('migrate', [
            '--database' => 'sqlite',
            '--path' => 'database/migrations/2026_12_16_000001_create_invoise_rj_core_f02_state_f02_table.php',
            '--realpath' => false,
        ]);
    }

    /**
     * @param list<float> $samples
     */
    private static function percentile(array $samples, float $percentile): float
    {
        sort($samples, SORT_NUMERIC);
        $count = count($samples);
        if ($count === 0) {
            return 0.0;
        }
        $index = (int) ceil(($percentile / 100.0) * $count) - 1;
        $index = max(0, min($count - 1, $index));

        return $samples[$index];
    }

    /**
     * @return list<array<string, string>>
     */
    private static function buildLineItems(int $count): array
    {
        $items = [];
        for ($i = 1; $i <= $count; $i++) {
            $items[] = [
                'line_id' => 'line-' . $i,
                'description' => 'SLA Line Item #' . $i,
                'quantity' => (string) (($i % 5) + 1),
                'unit_price' => number_format(10 + ($i % 50), 2, '.', ''),
                'source_currency' => 'USD',
                'tax_category' => 'S',
            ];
        }

        return $items;
    }

    public function testSla1P95BatchTurnaroundUnder650Ms(): void
    {
        $service = new MultiCurrencyAutomatedTaxGstService();
        $lineItems = self::buildLineItems(100);
        $latenciesMs = [];

        for ($batch = 1; $batch <= 30; $batch++) {
            $payload = [
                'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
                'source_currency' => 'USD',
                'target_currency' => 'INR',
                'fx_rate_override' => '84.25',
                'tax_regime' => 'IN_GST',
                'country_code' => 'IN',
                'peppol_scheme_id' => '0088',
                'metadata' => null,
                'line_items' => $lineItems,
            ];

            $start = microtime(true);
            $result = $service->executePipeline(
                'tenant-sla-bench',
                'idem-sla-batch-' . $batch,
                $payload,
                'corr-sla-batch-' . $batch
            );
            $latenciesMs[] = (microtime(true) - $start) * 1000.0;

            self::assertSame(64, strlen($result['audit_checksum']));
        }

        $p95Ms = self::percentile($latenciesMs, 95.0);
        self::assertLessThan(
            650.0,
            $p95Ms,
            sprintf('P95 batch turnaround %.2fms exceeded 650ms SLA ceiling.', $p95Ms)
        );
    }

    public function testSla2CacheHitDeterminismAtLeast99Point5Percent(): void
    {
        $cache = new DeterministicMemoCache(1024);
        $engine = new FxAndTaxEngine();

        $line = [
            'line_id' => 'line-det-1',
            'description' => 'Deterministic Enterprise Seat',
            'quantity' => '4',
            'unit_price' => '49.99',
            'source_currency' => 'EUR',
            'tax_category' => 'S',
        ];
        $context = [
            'target_currency' => 'USD',
            'fx_rate_override' => '1.0875',
            'tax_regime' => 'US_SALES',
            'state_code' => 'NY',
        ];

        $baselineChecksum = null;
        for ($i = 0; $i < 1000; $i++) {
            $computed = $engine->calculateLine($line, $context, $cache);
            $withoutCacheFlag = $computed;
            unset($withoutCacheFlag['cache_hit']);
            $encoded = json_encode($withoutCacheFlag, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $checksum = hash('sha256', is_string($encoded) ? $encoded : '');

            if ($baselineChecksum === null) {
                $baselineChecksum = $checksum;
            } else {
                self::assertSame($baselineChecksum, $checksum, 'Non-deterministic output detected on identical input.');
            }
        }

        $stats = $cache->stats();
        self::assertGreaterThanOrEqual(
            0.995,
            $stats['hit_rate'],
            sprintf('Cache hit rate %.6f fell below 99.5%% SLA target.', $stats['hit_rate'])
        );
    }

    public function testSla3ZeroOomUnder5xBurstLoadViaZeroCopyBatchPipeline(): void
    {
        $pipeline = new ZeroCopyBatchPipeline();
        $engine = new FxAndTaxEngine();
        $cache = new DeterministicMemoCache(512);

        $baselineMemory = memory_get_usage(true);
        $context = [
            'target_currency' => 'EUR',
            'fx_rate_override' => '0.92',
            'tax_regime' => 'EU_VAT',
            'country_code' => 'FR',
        ];

        $generator = static function (): \Generator {
            for ($i = 1; $i <= 2500; $i++) {
                yield [
                    'line_id' => 'burst-' . $i,
                    'description' => 'Burst Line #' . $i,
                    'quantity' => '2',
                    'unit_price' => '25.50',
                    'source_currency' => 'USD',
                    'tax_category' => 'S',
                ];
            }
        };

        $processedCount = 0;
        foreach ($pipeline->streamWindows($generator(), 100) as $window) {
            foreach ($window['items'] as $item) {
                $engine->calculateLine($item, $context, $cache);
                $processedCount++;
            }
        }

        $peakMemoryBytes = memory_get_peak_usage(true);
        $deltaBytes = max(0, memory_get_usage(true) - $baselineMemory);

        self::assertSame(2500, $processedCount);
        self::assertLessThanOrEqual(
            256 * 1024 * 1024,
            $peakMemoryBytes,
            sprintf('Peak memory %.2f MB exceeded 256 MB OOM ceiling.', $peakMemoryBytes / (1024 * 1024))
        );
        self::assertLessThanOrEqual(
            64 * 1024 * 1024,
            $deltaBytes,
            sprintf('Post-stream memory delta %.2f MB exceeded 64 MB bound.', $deltaBytes / (1024 * 1024))
        );
    }

    public function testSla4DeterministicOfflineFallbackUnder500Ms(): void
    {
        $degradedAdapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_DEGRADED,
        ]);
        $service = new MultiCurrencyAutomatedTaxGstService();
        $lineItems = self::buildLineItems(50);

        $latenciesMs = [];
        for ($i = 1; $i <= 25; $i++) {
            $payload = [
                'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
                'source_currency' => 'GBP',
                'target_currency' => 'USD',
                'fx_rate_override' => '1.27',
                'tax_regime' => 'UK_VAT',
                'country_code' => 'GB',
                'peppol_scheme_id' => '0088',
                'metadata' => null,
                'line_items' => $lineItems,
            ];

            $corrId = 'corr-sla-offline-' . $i;
            $start = microtime(true);
            $result = $service->executePipeline(
                'tenant-sla-offline',
                'idem-sla-offline-' . $i,
                $payload,
                $corrId,
                static fn (array $ctx): array => $degradedAdapter->dispatch($ctx, $corrId)
            );
            $latenciesMs[] = (microtime(true) - $start) * 1000.0;

            self::assertSame('DEGRADED_FALLBACK', $result['status']);
            self::assertTrue($result['degraded_fallback_used']);
            self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $result['error_envelope']['code']);
        }

        $maxMs = max($latenciesMs);
        $p95Ms = self::percentile($latenciesMs, 95.0);

        self::assertLessThan(
            500.0,
            $maxMs,
            sprintf('Max offline fallback latency %.2fms exceeded 500ms SLA ceiling.', $maxMs)
        );
        self::assertLessThan(
            500.0,
            $p95Ms,
            sprintf('P95 offline fallback latency %.2fms exceeded 500ms SLA ceiling.', $p95Ms)
        );
    }
}
