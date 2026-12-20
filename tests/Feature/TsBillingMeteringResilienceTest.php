<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\Ts\CircuitBreaker;
use Core\Ts\TsBillingMeteringSidecarApiAdapter;
use Core\Ts\TsBillingMeteringSidecarApiSchema;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class TsBillingMeteringResilienceTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/ts-billing-metering-sidecar-api';

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
        ]);
        DB::purge('sqlite');
        DB::setDefaultConnection('sqlite');

        Schema::connection('sqlite')->dropIfExists('invoise_rj_core_f01_state_f01');
        $migration = require base_path('database/migrations/2026_12_15_000001_create_invoise_rj_core_f01_state_f01_table.php');
        $migration->up();
    }

    private function validPayload(array $overrides = []): array
    {
        return array_replace_recursive([
            'schema_version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'billing_period' => '2026-12',
            'currency' => 'USD',
            'tax_rate_bps' => 800,
            'metering_events' => [
                [
                    'event_id' => 'evt-resilience-001',
                    'metric_key' => 'compute_ms',
                    'quantity' => 500,
                    'unit_price_minor' => 4,
                ],
            ],
        ], $overrides);
    }

    public function test_concurrent_idempotency_race_replays_deterministically_and_rejects_conflict(): void
    {
        $payload = $this->validPayload();
        $headers = [
            'X-Tenant-Id' => 'tenant-race',
            'X-Actor-Role' => 'billing_operator',
            'Idempotency-Key' => 'idem-race-001',
            'X-Correlation-Id' => 'corr-race-001',
            'ZedToken' => 'zt_v1_racetoken012345678',
        ];

        // First writer wins the insert
        $winner = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $winner->assertStatus(201);
        $executionId = $winner->json('execution_id');
        $checksum = $winner->json('audit_checksum');

        // Simulated concurrent duplicate writer with identical payload -> deterministic replay
        $duplicate = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $duplicate->assertStatus(200);
        $duplicate->assertJsonPath('replayed', true);
        $this->assertSame($executionId, $duplicate->json('execution_id'));
        $this->assertSame($checksum, $duplicate->json('audit_checksum'));
        $this->assertSame(
            1,
            DB::connection('sqlite')->table('invoise_rj_core_f01_state_f01')->count()
        );

        // Simulated concurrent writer with conflicting payload on same idempotency key -> 409
        $conflicting = $this->withHeaders($headers)->postJson(
            self::BASE_URI,
            $this->validPayload(['billing_period' => '2026-11'])
        );
        $conflicting->assertStatus(409);
        $this->assertStringContainsString('IDEMPOTENCY_CONFLICT', json_encode($conflicting->json()));
    }

    public function test_optimistic_locking_rejects_stale_version_transition_with_409(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-lock',
            'X-Actor-Role' => 'billing_operator',
            'Idempotency-Key' => 'idem-lock-001',
        ];

        $created = $this->withHeaders($headers)->postJson(self::BASE_URI, $this->validPayload());
        $created->assertStatus(201);
        $executionId = $created->json('execution_id');

        // Advance version 1 -> 2
        $firstTransition = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-lock',
            'X-Actor-Role' => 'billing_operator',
        ])->postJson(self::BASE_URI . '/' . $executionId . '/transitions', [
            'schema_version' => 'internal.core.v1',
                'target_status' => 'COMPLETED',
            'expected_version' => 1,
            'reason' => 'primary_worker_commit',
        ]);
        $firstTransition->assertStatus(200);
        $this->assertSame(2, $firstTransition->json('version'));

        // Stale concurrent worker attempts transition with expected_version = 1 -> 409
        $staleTransition = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-lock',
            'X-Actor-Role' => 'billing_operator',
        ])->postJson(self::BASE_URI . '/' . $executionId . '/transitions', [
            'target_state' => 'FAILED',
            'expected_version' => 1,
            'reason' => 'stale_worker_race',
        ]);
        $staleTransition->assertStatus(409);
    }

    public function test_chaos_degraded_sidecar_triggers_sub_500ms_deterministic_offline_fallback(): void
    {
        $degradedAdapter = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
            ],
            circuitBreaker: new CircuitBreaker(5, 30.0, 15.0),
            transport: static function (): array {
                return ['status' => 503, 'body' => ['error' => 'sidecar_injected_chaos_outage']];
            },
            sleeper: static function (int $ms): void {
            }
        );

        $this->app->instance(TsBillingMeteringSidecarApiAdapter::class, $degradedAdapter);

        $startNs = hrtime(true);
        $response = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-chaos',
            'X-Actor-Role' => 'billing_operator',
            'Idempotency-Key' => 'idem-chaos-001',
            'X-Correlation-Id' => 'corr-chaos-001',
            'ZedToken' => 'zt_v1_chaostoken98765432',
        ])->postJson(self::BASE_URI, $this->validPayload());
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000;

        $this->assertLessThan(500.0, $elapsedMs, sprintf('Fallback exceeded 500ms SLA: %.2fms', $elapsedMs));
        $this->assertContains($response->getStatusCode(), [200, 201, 202]);

        $body = $response->json();
        $this->assertSame('DEGRADED_FALLBACK', $body['status']);
        $this->assertTrue($body['degraded_fallback_used']);
        $this->assertIsArray($body['error_envelope']);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $body['error_envelope']['code']);
        $this->assertTrue($body['error_envelope']['retryable']);
        $this->assertSame('corr-chaos-001', $body['error_envelope']['correlation_id']);
    }

    public function test_repository_tenant_scoped_queries_and_optimistic_lock_conflict(): void
    {
        /** @var \App\Repositories\TsBillingMeteringStateRepository $repo */
        $repo = $this->app->make(\App\Repositories\TsBillingMeteringStateRepository::class);

        $created = $repo->atomicIdempotentCreate([
            'execution_id' => 'exec-repo-001',
            'tenant_id' => 'tenant-repo',
            'idempotency_key' => 'idem-repo-001',
            'schema_version' => 'internal.core.v1',
            'status' => 'CHECKPOINTED',
            'payload_json' => '{"a":1}',
            'request_fingerprint' => str_repeat('a', 64),
            'previous_checksum' => str_repeat('0', 64),
            'audit_checksum' => str_repeat('b', 64),
            'version' => 1,
            'correlation_id' => 'corr-repo-1',
            'degraded_fallback_used' => false,
        ]);

        $this->assertFalse($created['replayed']);
        $this->assertFalse($created['conflict']);

        $found = $repo->findByTenantAndExecutionId('tenant-repo', 'exec-repo-001');
        $this->assertNotNull($found);
        $this->assertNull($repo->findByTenantAndExecutionId('tenant-other', 'exec-repo-001'));

        $staleCopy = $repo->findByExecutionId('exec-repo-001');
        $this->assertNotNull($staleCopy);

        // First transition succeeds (version 1 -> 2)
        $updated = $repo->atomicTransition(
            $found,
            'COMPLETED',
            ['a' => 2],
            str_repeat('c', 64),
            'corr-repo-2',
            false
        );
        $this->assertSame(2, (int) $updated->version);
        $this->assertSame('COMPLETED', $updated->status);
        $this->assertSame(['a' => 2], $updated->getDecodedPayload());
        $this->assertSame(1, \App\Models\TsBillingMeteringState::query()->forTenant('tenant-repo')->count());

        // Second transition using stale version=1 raises 409 OPTIMISTIC_LOCK_CONFLICT
        try {
            $repo->atomicTransition(
                $staleCopy,
                'FAILED',
                ['a' => 3],
                str_repeat('d', 64),
                'corr-repo-3',
                false
            );
            $this->fail('Expected OPTIMISTIC_LOCK_CONFLICT');
        } catch (\Core\Ts\DomainException $e) {
            $this->assertSame('OPTIMISTIC_LOCK_CONFLICT', $e->getErrorCode());
            $this->assertSame(409, $e->getHttpStatus());
            $this->assertTrue($e->isRetryable());
        }
    }
}
