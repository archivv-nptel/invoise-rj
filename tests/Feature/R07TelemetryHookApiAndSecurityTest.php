<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\R07TelemetryHookServiceProvider;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use RuntimeException;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookAdapter;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookSchema;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookService;
use Tests\TestCase;

final class R07TelemetryHookApiAndSecurityTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/r07-telemetry-error-usage-metering-hook';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->app->register(R07TelemetryHookServiceProvider::class);

        /** @var Migration $migration */
        $migration = require base_path('database/migrations/2026_12_18_000011_create_invoise_rj_telemetry_slo_windows_f11_table.php');
        $migration->down();
        $migration->up();
    }

    public function testHealthzReturnsOkWithOwn14Metadata(): void
    {
        $response = $this->getJson(self::BASE_URI . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature', 'R20-F11')
            ->assertJsonPath('contract', R07TelemetryErrorUsageMeteringHookSchema::CONTRACT_ID)
            ->assertJsonPath('schema', R07TelemetryErrorUsageMeteringHookSchema::CONTRACT_SCHEMA)
            ->assertJsonPath('cpu_overhead_sla_pct', 1.5);
    }

    public function testIngestIdempotencyReplayConflictAndGetById(): void
    {
        $payload = $this->samplePayload();
        $headers = [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f11:execute,r20:f11:read',
            'Idempotency-Key' => 'idem-f11-001',
        ];

        $created = $this->postJson(self::BASE_URI . '/ingest', $payload, $headers);
        $created->assertStatus(201)
            ->assertJsonPath('replayed', false)
            ->assertJsonPath('tenant_id', 'tenant-alpha')
            ->assertJsonPath('status', 'processed')
            ->assertJsonPath('cloudevent.specversion', '1.0')
            ->assertJsonPath('cloudevent.type', R07TelemetryErrorUsageMeteringHookSchema::CLOUDEVENT_TYPE)
            ->assertJsonPath('cloudevent.source', R07TelemetryErrorUsageMeteringHookSchema::CLOUDEVENT_SOURCE)
            ->assertJsonPath('result.slo_window.instrumentation_sla.within_sla', true);

        $recordId = (string) $created->json('id');
        self::assertNotSame('', $recordId);

        // Replay with identical Idempotency-Key + identical payload -> 200
        $replayed = $this->postJson(self::BASE_URI . '/ingest', $payload, $headers);
        $replayed->assertStatus(200)
            ->assertJsonPath('replayed', true)
            ->assertJsonPath('id', $recordId)
            ->assertJsonPath('audit_checksum', $created->json('audit_checksum'));

        // Conflict with identical Idempotency-Key + different payload -> 409
        $modifiedPayload = $payload;
        $modifiedPayload['service_name'] = 'invoise-billing-different';
        $conflict = $this->postJson(self::BASE_URI . '/ingest', $modifiedPayload, $headers);
        $conflict->assertStatus(409);

        // Fetch by ID for owning tenant -> 200
        $fetched = $this->getJson(self::BASE_URI . '/' . $recordId, [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f11:read',
        ]);
        $fetched->assertStatus(200)
            ->assertJsonPath('id', $recordId)
            ->assertJsonPath('tenant_id', 'tenant-alpha')
            ->assertJsonPath('audit_checksum', $created->json('audit_checksum'));
    }

    public function testHundredPercentRetentionOfErrorsHighLatencyAndCostAnomalies(): void
    {
        $spans = [];
        for ($i = 0; $i < 25; $i++) {
            $spans[] = [
                'trace_id' => 'tr-norm-' . $i,
                'span_id' => 'sp-norm-' . $i,
                'operation' => 'GET /clients',
                'duration_ms' => 30.0,
                'status' => 'OK',
                'cost_usd' => 0.001,
                'tokens_total' => 50,
            ];
        }
        $spans[] = [
            'trace_id' => 'tr-err-api',
            'span_id' => 'sp-err-api',
            'operation' => 'POST /charges',
            'duration_ms' => 90.0,
            'status' => 'ERROR',
            'http_status' => 500,
        ];
        $spans[] = [
            'trace_id' => 'tr-slow-api',
            'span_id' => 'sp-slow-api',
            'operation' => 'POST /reports/export',
            'duration_ms' => 1850.0,
            'status' => 'OK',
        ];
        $spans[] = [
            'trace_id' => 'tr-cost-api',
            'span_id' => 'sp-cost-api',
            'operation' => 'POST /ai/forecast',
            'duration_ms' => 250.0,
            'status' => 'OK',
            'cost_usd' => 2.25,
            'tokens_total' => 75000,
        ];

        $response = $this->postJson(
            self::BASE_URI . '/ingest',
            [
                'service_name' => 'invoise-api',
                'spans' => $spans,
                'slo_config' => [
                    'nominal_sample_rate' => 0.05,
                    'high_latency_threshold_ms' => 1000.0,
                    'cost_anomaly_threshold_usd' => 0.50,
                ],
            ],
            [
                'X-Tenant-Id' => 'tenant-sampler',
                'X-Tenant-Scopes' => 'r20:f11:execute',
                'Idempotency-Key' => 'idem-sampler-001',
            ]
        );

        $response->assertStatus(201)
            ->assertJsonPath('result.sampling.error_retention_rate', 1)
            ->assertJsonPath('result.sampling.high_latency_retention_rate', 1)
            ->assertJsonPath('result.sampling.cost_anomaly_retention_rate', 1)
            ->assertJsonPath('result.sampling.anomaly_retention_rate', 1)
            ->assertJsonPath('result.sampling.retention_breakdown.error', 1)
            ->assertJsonPath('result.sampling.retention_breakdown.high_latency', 1)
            ->assertJsonPath('result.sampling.retention_breakdown.cost_anomaly', 1);
    }

    public function testCrossTenantIdorDeniedWith403(): void
    {
        $created = $this->postJson(self::BASE_URI . '/ingest', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-owner',
            'X-Tenant-Scopes' => 'r20:f11:execute',
            'Idempotency-Key' => 'idem-idor-001',
        ]);
        $created->assertStatus(201);
        $recordId = (string) $created->json('id');

        $idorAttempt = $this->getJson(self::BASE_URI . '/' . $recordId, [
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Tenant-Scopes' => 'r20:f11:read',
        ]);
        $idorAttempt->assertStatus(403)
            ->assertJsonPath('error.code', 'R20_F11_FORBIDDEN');
    }

    public function testMissingAndInvalidTenantRejected(): void
    {
        $missingTenant = $this->postJson(self::BASE_URI . '/ingest', $this->samplePayload(), [
            'X-Tenant-Scopes' => 'r20:f11:execute',
            'Idempotency-Key' => 'idem-missing-tenant',
        ]);
        $missingTenant->assertStatus(401);

        $invalidTenant = $this->postJson(self::BASE_URI . '/ingest', $this->samplePayload(), [
            'X-Tenant-Id' => '../invalid tenant!',
            'X-Tenant-Scopes' => 'r20:f11:execute',
            'Idempotency-Key' => 'idem-invalid-tenant',
        ]);
        $invalidTenant->assertStatus(422);
    }

    public function testReadOnlyScopeCannotExecuteIngest(): void
    {
        $response = $this->postJson(self::BASE_URI . '/ingest', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-readonly',
            'X-Tenant-Scopes' => 'r20:f11:read',
            'Idempotency-Key' => 'idem-readonly-001',
        ]);

        $response->assertStatus(403)
            ->assertJsonPath('error.code', 'R20_F11_FORBIDDEN');
    }

    public function testDegradedFallbackExecutesUnder500msWhenCollectorUnavailable(): void
    {
        $failingAdapter = new R07TelemetryErrorUsageMeteringHookAdapter(
            standaloneMode: false,
            otlpEndpoint: 'https://otel-collector.example.com/v1/traces',
            failureThreshold: 1,
            transport: static function (): array {
                throw new RuntimeException('simulated upstream collector outage');
            }
        );

        $this->app->singleton(R07TelemetryErrorUsageMeteringHookAdapter::class, static fn (): R07TelemetryErrorUsageMeteringHookAdapter => $failingAdapter);
        $this->app->forgetInstance(R07TelemetryErrorUsageMeteringHookService::class);

        $startedNs = hrtime(true);
        $response = $this->postJson(self::BASE_URI . '/ingest', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-fallback',
            'X-Tenant-Scopes' => 'r20:f11:execute',
            'Idempotency-Key' => 'idem-fallback-001',
        ]);
        $elapsedMs = (hrtime(true) - $startedNs) / 1_000_000.0;

        $response->assertStatus(201)
            ->assertJsonPath('status', 'degraded')
            ->assertJsonPath('result.degraded', true)
            ->assertJsonPath('result.delivery.mode', 'degraded_local_fallback');

        self::assertLessThan(500.0, $elapsedMs);
    }

    /**
     * @return array<string, mixed>
     */
    private function samplePayload(): array
    {
        return [
            'service_name' => 'invoise-billing',
            'environment' => 'production',
            'window_seconds' => 300,
            'spans' => [
                [
                    'trace_id' => 'tr-001',
                    'span_id' => 'sp-001',
                    'operation' => 'POST /invoices',
                    'duration_ms' => 75.5,
                    'status' => 'OK',
                    'tokens_total' => 250,
                    'cost_usd' => 0.005,
                ],
                [
                    'trace_id' => 'tr-002',
                    'span_id' => 'sp-002',
                    'operation' => 'POST /payments/capture',
                    'duration_ms' => 140.0,
                    'status' => 'ERROR',
                    'http_status' => 503,
                    'tokens_total' => 120,
                    'cost_usd' => 0.002,
                ],
            ],
            'observed_cpu_overhead_pct' => 0.45,
        ];
    }
}
