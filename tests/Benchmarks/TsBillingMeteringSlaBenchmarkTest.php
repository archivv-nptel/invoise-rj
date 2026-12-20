<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use Core\Ts\CircuitBreaker;
use Core\Ts\TsBillingMeteringSidecarApiAdapter;
use Core\Ts\TsBillingMeteringSidecarApiSchema;
use Core\Ts\TsBillingMeteringSidecarApiService;
use PHPUnit\Framework\TestCase;

final class TsBillingMeteringSlaBenchmarkTest extends TestCase
{
    private const CORE_ITERATIONS = 350;
    private const FALLBACK_ITERATIONS = 50;
    private const MAX_P95_LATENCY_MS = 180.0;
    private const MIN_THROUGHPUT_OPS_PER_SEC = 500.0;
    private const MAX_PEAK_MEMORY_BYTES = 1288490188; // 1.2 GB
    private const MAX_FALLBACK_LATENCY_MS = 500.0;

    private function benchmarkPayload(int $index): array
    {
        return [
            'schema_version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'billing_period' => '2026-12',
            'currency' => 'USD',
            'tax_rate_bps' => 825,
            'metering_events' => [
                [
                    'event_id' => sprintf('evt-bench-%04d-a', $index),
                    'metric_key' => 'api_calls',
                    'quantity' => 250 + ($index % 17),
                    'unit_price_minor' => 12,
                ],
                [
                    'event_id' => sprintf('evt-bench-%04d-b', $index),
                    'metric_key' => 'pdf_renders',
                    'quantity' => 5 + ($index % 5),
                    'unit_price_minor' => 150,
                ],
            ],
        ];
    }

    public function test_core_execution_kernel_meets_p95_throughput_and_memory_slas(): void
    {
        $service = new TsBillingMeteringSidecarApiService();

        // Warm-up passes
        for ($w = 0; $w < 10; $w++) {
            $service->executePipeline(
                'tenant-bench-warmup',
                sprintf('idem-warmup-%02d', $w),
                $this->benchmarkPayload($w),
                sprintf('corr-warmup-%02d', $w)
            );
        }

        $latenciesMs = [];
        $suiteStartNs = hrtime(true);

        for ($i = 0; $i < self::CORE_ITERATIONS; $i++) {
            $payload = $this->benchmarkPayload($i);
            $iterStartNs = hrtime(true);
            $result = $service->executePipeline(
                'tenant-bench',
                sprintf('idem-bench-%04d', $i),
                $payload,
                sprintf('corr-bench-%04d', $i)
            );
            $iterElapsedMs = (hrtime(true) - $iterStartNs) / 1_000_000;
            $latenciesMs[] = $iterElapsedMs;

            $this->assertSame('CHECKPOINTED', $result['status']);
        }

        $totalSeconds = max((hrtime(true) - $suiteStartNs) / 1_000_000_000, 0.000001);
        $throughputOpsPerSec = self::CORE_ITERATIONS / $totalSeconds;

        sort($latenciesMs, SORT_NUMERIC);
        $p95Index = (int) ceil(count($latenciesMs) * 0.95) - 1;
        $p95LatencyMs = $latenciesMs[max(0, min($p95Index, count($latenciesMs) - 1))];
        $peakMemoryBytes = memory_get_peak_usage(true);

        $this->assertLessThan(
            self::MAX_P95_LATENCY_MS,
            $p95LatencyMs,
            sprintf('P95 latency %.3fms exceeded SLA of %.1fms', $p95LatencyMs, self::MAX_P95_LATENCY_MS)
        );
        $this->assertGreaterThanOrEqual(
            self::MIN_THROUGHPUT_OPS_PER_SEC,
            $throughputOpsPerSec,
            sprintf('Throughput %.2f ops/sec below SLA of %.1f ops/sec', $throughputOpsPerSec, self::MIN_THROUGHPUT_OPS_PER_SEC)
        );
        $this->assertLessThanOrEqual(
            self::MAX_PEAK_MEMORY_BYTES,
            $peakMemoryBytes,
            sprintf('Peak memory %d bytes exceeded SLA of %d bytes (1.2 GB)', $peakMemoryBytes, self::MAX_PEAK_MEMORY_BYTES)
        );
    }

    public function test_degraded_fallback_latency_stays_under_500ms_across_50_invocations(): void
    {
        $service = new TsBillingMeteringSidecarApiService();
        $adapter = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'mtls_sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
            ],
            circuitBreaker: new CircuitBreaker(5, 30.0, 15.0),
            transport: static function (): array {
                return ['status' => 503, 'body' => '{"error":"benchmark_simulated_outage"}'];
            },
            sleeper: static function (int $ms): void {}
        );

        $maxFallbackLatencyMs = 0.0;

        for ($i = 0; $i < self::FALLBACK_ITERATIONS; $i++) {
            $payload = $this->benchmarkPayload($i);
            $correlationId = sprintf('corr-fb-bench-%03d', $i);

            $startNs = hrtime(true);
            $fallback = $service->executePipeline(
                'tenant-fb-bench',
                sprintf('idem-fb-bench-%03d', $i),
                $payload,
                $correlationId,
                static fn (array $ctx): array => $adapter->dispatch($ctx, $correlationId)
            );
            $elapsedMs = (hrtime(true) - $startNs) / 1_000_000;

            if ($elapsedMs > $maxFallbackLatencyMs) {
                $maxFallbackLatencyMs = $elapsedMs;
            }

            $this->assertSame('DEGRADED_FALLBACK', $fallback['status']);
            $this->assertTrue($fallback['degraded_fallback_used']);
            $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $fallback['error_envelope']['code']);
        }

        $this->assertLessThan(
            self::MAX_FALLBACK_LATENCY_MS,
            $maxFallbackLatencyMs,
            sprintf('Max degraded fallback latency %.3fms exceeded SLA of %.1fms', $maxFallbackLatencyMs, self::MAX_FALLBACK_LATENCY_MS)
        );
    }
}
