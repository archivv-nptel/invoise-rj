<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\Client\CircuitBreaker;
use Core\Client\ClientSelfServicePaymentPortalsAdapter;
use Core\Client\ClientSelfServicePaymentPortalsSchema;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class ClientPaymentPortalResilienceTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/client-self-service-payment-portals';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
            'foreign_key_constraints' => true,
        ]);

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $migration = require base_path('database/migrations/2026_12_16_000004_create_invoise_rj_core_f05_state_f05_table.php');
        $migration->up();
    }

    private function schemaVersion(): string
    {
        return defined(ClientSelfServicePaymentPortalsSchema::class . '::SCHEMA_VERSION')
            ? ClientSelfServicePaymentPortalsSchema::SCHEMA_VERSION
            : '1.0.0';
    }

    private function operatorHeaders(string $idempotencyKey): array
    {
        return [
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'portal_operator',
            'Idempotency-Key' => $idempotencyKey,
            'X-Correlation-Id' => 'corr-resilience-' . $idempotencyKey,
            'X-Zed-Token' => 'zt_valid_resilience_001',
        ];
    }

    private function basePayload(array $overrides = []): array
    {
        return array_merge([
            'schema_version' => $this->schemaVersion(),
            'client_id' => 'cli_res_001',
            'invoice_id' => 'inv_res_001',
            'amount' => '320.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'portal_session_id' => 'psess_res_001',
        ], $overrides);
    }

    public function testIdempotencyRaceReplaysWith200AndRejectsMutatedPayloadWith409(): void
    {
        $idempotencyKey = 'idem-race-001';
        $payload = $this->basePayload();

        $first = $this->withHeaders($this->operatorHeaders($idempotencyKey))
            ->postJson(self::BASE_URI, $payload);
        $first->assertStatus(201)
            ->assertJson(['replayed' => false, 'version' => 1]);

        $executionId = (string) $first->json('execution_id');
        $checksum = (string) $first->json('audit_checksum');

        for ($i = 0; $i < 3; $i++) {
            $replay = $this->withHeaders($this->operatorHeaders($idempotencyKey))
                ->postJson(self::BASE_URI, $payload);
            $replay->assertStatus(200)
                ->assertJson([
                    'execution_id' => $executionId,
                    'audit_checksum' => $checksum,
                    'replayed' => true,
                    'version' => 1,
                ]);
        }

        $conflict = $this->withHeaders($this->operatorHeaders($idempotencyKey))
            ->postJson(self::BASE_URI, $this->basePayload(['amount' => '999.00']));
        $conflict->assertStatus(409)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);
    }

    public function testOptimisticLockRejectsConcurrentStaleVersionWith409(): void
    {
        $created = $this->withHeaders($this->operatorHeaders('idem-optlock-001'))
            ->postJson(self::BASE_URI, $this->basePayload());
        $created->assertStatus(201);
        $executionId = (string) $created->json('execution_id');

        $writerA = $this->withHeaders($this->operatorHeaders('idem-optlock-writer-a'))
            ->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
                'target_status' => 'PAYMENT_INITIATED',
                'expected_version' => 1,
                'schema_version' => $this->schemaVersion(),
                'reason' => 'Writer A wins optimistic lock',
            ]);
        $writerA->assertStatus(200)
            ->assertJson([
                'execution_id' => $executionId,
                'status' => 'PAYMENT_INITIATED',
                'version' => 2,
            ]);

        $writerB = $this->withHeaders($this->operatorHeaders('idem-optlock-writer-b'))
            ->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
                'target_status' => 'PAYMENT_INITIATED',
                'expected_version' => 1,
                'schema_version' => $this->schemaVersion(),
                'reason' => 'Writer B has stale version 1',
            ]);
        $writerB->assertStatus(409)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);

        $shown = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'viewer',
            'X-Correlation-Id' => 'corr-optlock-verify',
            'X-Zed-Token' => 'zt_valid_resilience_001',
        ])->getJson(self::BASE_URI . '/' . $executionId);

        $shown->assertStatus(200)
            ->assertJson([
                'execution_id' => $executionId,
                'status' => 'PAYMENT_INITIATED',
                'version' => 2,
            ]);
    }

    public function testDegradedSidecarFallbackCompletesUnder500MsWithProviderUnavailable(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'r20_f05_res_' . bin2hex(random_bytes(6));
        mkdir($tmpDir, 0700, true);
        $cert = $tmpDir . DIRECTORY_SEPARATOR . 'c.crt';
        $key = $tmpDir . DIRECTORY_SEPARATOR . 'c.key';
        $ca = $tmpDir . DIRECTORY_SEPARATOR . 'ca.crt';
        file_put_contents($cert, 'CERT');
        file_put_contents($key, 'KEY');
        file_put_contents($ca, 'CA');

        $failingAdapter = new ClientSelfServicePaymentPortalsAdapter(
            mode: ClientSelfServicePaymentPortalsAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.invoiserj.internal/v1/portal/verify',
            allowedHosts: ['sidecar.invoiserj.internal'],
            mtlsConfig: ['cert_path' => $cert, 'key_path' => $key, 'ca_path' => $ca],
            circuitBreaker: new CircuitBreaker(2, 30.0, 10.0),
            maxRetries: 1,
            baseBackoffMs: 0,
            httpClient: static function (): array {
                return [
                    'status' => 503,
                    'body' => '{"error_code":"OWN20_PROVIDER_UNAVAILABLE"}',
                    'headers' => [],
                ];
            },
            hostResolver: static fn (string $host): array => ['198.51.100.42'],
            sleeper: static function (): void {}
        );

        $this->app->instance(ClientSelfServicePaymentPortalsAdapter::class, $failingAdapter);

        $startNs = hrtime(true);
        $response = $this->withHeaders($this->operatorHeaders('idem-degraded-001'))
            ->postJson(self::BASE_URI, $this->basePayload());
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

        $this->assertLessThan(
            500.0,
            $elapsedMs,
            sprintf('Degraded sidecar fallback took %.2fms, exceeding 500ms budget', $elapsedMs),
        );

        $this->assertContains($response->getStatusCode(), [200, 201, 202, 503]);
        $response->assertJson([
            'degraded_fallback_used' => true,
            'error_envelope' => [
                'error_code' => 'OWN20_PROVIDER_UNAVAILABLE',
            ],
        ]);
    }
}
