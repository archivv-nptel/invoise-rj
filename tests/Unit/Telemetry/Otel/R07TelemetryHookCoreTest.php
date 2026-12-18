<?php

declare(strict_types=1);

namespace Tests\Unit\Telemetry\Otel;

use PHPUnit\Framework\TestCase;
use RuntimeException;
use Telemetry\Otel\AdaptiveTraceSampler;
use Telemetry\Otel\ChecksumChain;
use Telemetry\Otel\DomainException;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookAdapter;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookService;
use Telemetry\Otel\SloWindowAggregator;
use Telemetry\Otel\TenantAuthorizer;

final class R07TelemetryHookCoreTest extends TestCase
{
    public function testAdaptiveSamplerRetainsAllErrorsHighLatencyAndCostAnomalies(): void
    {
        $sampler = new AdaptiveTraceSampler(
            defaultNominalSampleRate: 0.10,
            defaultHighLatencyThresholdMs: 1000.0,
            defaultCostAnomalyThresholdUsd: 0.50,
            defaultTokenAnomalyThreshold: 50000
        );

        $spans = [];
        for ($i = 0; $i < 40; $i++) {
            $spans[] = [
                'trace_id' => 'tr-nom-' . $i,
                'span_id' => 'sp-nom-' . $i,
                'operation' => 'GET /invoices',
                'duration_ms' => 45.0,
                'status' => 'OK',
                'cost_usd' => 0.001,
                'tokens_total' => 100,
            ];
        }

        $spans[] = [
            'trace_id' => 'tr-err-1',
            'span_id' => 'sp-err-1',
            'operation' => 'POST /payments',
            'duration_ms' => 120.0,
            'status' => 'ERROR',
            'http_status' => 502,
        ];
        $spans[] = [
            'trace_id' => 'tr-lat-1',
            'span_id' => 'sp-lat-1',
            'operation' => 'POST /pdf/render',
            'duration_ms' => 2450.0,
            'status' => 'OK',
        ];
        $spans[] = [
            'trace_id' => 'tr-cost-1',
            'span_id' => 'sp-cost-1',
            'operation' => 'POST /ai/summarize',
            'duration_ms' => 310.0,
            'status' => 'OK',
            'cost_usd' => 1.75,
            'tokens_total' => 64000,
        ];

        $result = $sampler->sample($spans);

        self::assertSame(43, $result['total_spans']);
        self::assertSame(1.0, $result['error_retention_rate']);
        self::assertSame(1.0, $result['high_latency_retention_rate']);
        self::assertSame(1.0, $result['cost_anomaly_retention_rate']);
        self::assertSame(1.0, $result['anomaly_retention_rate']);
        self::assertSame(1, $result['retention_breakdown']['error']);
        self::assertSame(1, $result['retention_breakdown']['high_latency']);
        self::assertSame(1, $result['retention_breakdown']['cost_anomaly']);
        self::assertGreaterThan(0, $result['dropped_count']);

        // Deterministic head sampling produces identical output on repeat runs
        $repeat = $sampler->sample($spans);
        self::assertSame($result['retained_count'], $repeat['retained_count']);
        self::assertSame($result['sampled_spans'], $repeat['sampled_spans']);
    }

    public function testSloWindowAggregatorComputesBurnRateMeteringAndCpuOverheadSla(): void
    {
        $aggregator = new SloWindowAggregator(maxCpuOverheadPct: 1.5, defaultSloTarget: 0.999);

        $spans = [
            [
                'trace_id' => 't1',
                'span_id' => 's1',
                'service' => 'billing-api',
                'operation' => 'POST /invoices',
                'duration_ms' => 50.0,
                'status' => 'OK',
                'tokens_total' => 500,
                'cost_usd' => 0.01,
            ],
            [
                'trace_id' => 't2',
                'span_id' => 's2',
                'service' => 'billing-api',
                'operation' => 'POST /invoices',
                'duration_ms' => 150.0,
                'status' => 'ERROR',
                'http_status' => 500,
                'tokens_total' => 1500,
                'cost_usd' => 0.03,
            ],
        ];

        $okSummary = $aggregator->aggregate($spans, [], ['slo_target' => 0.99], 0.42, 300);

        self::assertSame(2, $okSummary['slo']['total_requests']);
        self::assertSame(1, $okSummary['slo']['error_requests']);
        self::assertSame(0.5, $okSummary['slo']['error_rate']);
        self::assertSame(50.0, $okSummary['slo']['burn_rate']);
        self::assertSame('breached', $okSummary['slo']['status']);
        self::assertSame(2000, $okSummary['usage_metering']['total_tokens']);
        self::assertSame(0.04, $okSummary['usage_metering']['total_cost_usd']);
        self::assertTrue($okSummary['instrumentation_sla']['within_sla']);
        self::assertFalse($okSummary['instrumentation_sla']['adaptive_shedding_recommended']);

        $breachedSla = $aggregator->aggregate($spans, [], ['slo_target' => 0.99], 2.10, 300);
        self::assertFalse($breachedSla['instrumentation_sla']['within_sla']);
        self::assertTrue($breachedSla['instrumentation_sla']['adaptive_shedding_recommended']);
    }

    public function testChecksumChainDetectsTamperingAndMaintainsDeterminism(): void
    {
        $chain = new ChecksumChain();

        $p1 = ['b' => 2, 'a' => 1];
        $p1Reordered = ['a' => 1, 'b' => 2];

        $hash1 = $chain->compute($p1);
        self::assertSame($hash1, $chain->compute($p1Reordered));
        self::assertSame(64, strlen($hash1));

        $p2 = ['event' => 'window_2', 'count' => 12];
        $hash2 = $chain->compute($p2, $hash1);

        self::assertTrue($chain->verifyChain([
            ['payload' => $p1, 'audit_checksum' => $hash1],
            ['payload' => $p2, 'audit_checksum' => $hash2],
        ]));

        $tampered = ['event' => 'window_2', 'count' => 999];
        self::assertFalse($chain->verify($tampered, $hash2, $hash1));
    }

    public function testTenantAuthorizerEnforcesRbacAndCrossTenantIdor(): void
    {
        $authorizer = new TenantAuthorizer();

        self::assertSame('tenant-alpha', $authorizer->authorize('tenant-alpha', ['r20:f11:read'], TenantAuthorizer::SCOPE_READ));

        try {
            $authorizer->authorize('tenant-alpha', ['r20:f11:read'], TenantAuthorizer::SCOPE_EXECUTE);
            self::fail('Expected 403 forbidden for insufficient scope.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->httpStatus());
        }

        try {
            $authorizer->assertTenantOwnership('tenant-alpha', 'tenant-beta');
            self::fail('Expected 403 forbidden for cross-tenant IDOR.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->httpStatus());
        }
    }

    public function testAdapterBlocksSsrfCrlfAndOpensCircuitBreaker(): void
    {
        $adapter = new R07TelemetryErrorUsageMeteringHookAdapter(
            standaloneMode: false,
            otlpEndpoint: 'https://collector.example.com/v1/traces',
            failureThreshold: 2,
            transport: static function (): array {
                throw new RuntimeException('upstream timeout');
            }
        );

        foreach ([
            'http://collector.example.com/v1/traces',
            'https://localhost/v1/traces',
            'https://127.0.0.1/v1/traces',
            'https://169.254.169.254/latest/meta-data',
            'https://10.0.0.10/v1/traces',
            "https://collector.example.com/v1/traces\r\nX-Injected: 1",
        ] as $blockedUrl) {
            try {
                $adapter->validateEndpointUrl($blockedUrl);
                self::fail('Expected SSRF block for URL: ' . $blockedUrl);
            } catch (DomainException $e) {
                self::assertSame(400, $e->httpStatus());
            }
        }

        try {
            $adapter->sanitizeHeaders(['X-Tenant-Id' => "tenant-a\r\nEvil: yes"]);
            self::fail('Expected CRLF rejection.');
        } catch (DomainException $e) {
            self::assertSame(422, $e->httpStatus());
        }

        // Trigger circuit breaker after 2 failures
        for ($i = 0; $i < 2; $i++) {
            try {
                $adapter->export(['ping' => true]);
            } catch (DomainException $e) {
                self::assertSame(503, $e->httpStatus());
            }
        }

        self::assertSame('open', $adapter->circuitState()['state']);
    }

    public function testServiceDegradedFallbackCompletesUnder500ms(): void
    {
        $failingAdapter = new R07TelemetryErrorUsageMeteringHookAdapter(
            standaloneMode: false,
            otlpEndpoint: 'https://collector.example.com/v1/traces',
            failureThreshold: 1,
            transport: static function (): array {
                throw new RuntimeException('collector unavailable');
            }
        );

        $service = new R07TelemetryErrorUsageMeteringHookService(adapter: $failingAdapter);

        $started = hrtime(true);
        $response = $service->ingestTelemetry(
            'tenant-alpha',
            ['r20:f11:execute'],
            'idem-degraded-1',
            [
                'service_name' => 'invoise-api',
                'spans' => [
                    [
                        'trace_id' => 'tr-deg-1',
                        'span_id' => 'sp-deg-1',
                        'operation' => 'POST /invoices',
                        'duration_ms' => 85.0,
                        'status' => 'OK',
                    ],
                ],
            ]
        );
        $elapsedMs = (hrtime(true) - $started) / 1_000_000.0;

        self::assertSame(201, $response['http_status']);
        self::assertSame('degraded', $response['status']);
        self::assertTrue($response['result']['degraded']);
        self::assertLessThan(500.0, $elapsedMs);
    }
}
