<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Models\MultiCurrencyTaxState;
use App\Repositories\MultiCurrencyTaxStateRepository;
use Core\MultiCurrency\DomainException;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstAdapter;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstSchema;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstService;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class MultiCurrencyTaxResilienceTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/multi-currency-automated-tax-gst';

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
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function makePayload(string $idempotencyKey, array $overrides = []): array
    {
        return array_merge([
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'tenant_id' => 'tenant-resilience',
            'idempotency_key' => $idempotencyKey,
            'invoice_id' => 'inv-res-' . $idempotencyKey,
            'base_currency' => 'USD',
            'target_currency' => 'INR',
            'jurisdiction' => 'IN',
            'fx_rate_override' => '84.00000000',
            'tax_regime' => 'IN_GST',
            'peppol_scheme_id' => '0088',
            'seller_state' => 'MH',
            'buyer_state' => 'KA',
            'metadata' => null,
            'line_items' => [
                [
                    'description' => 'Resilience Suite',
                    'quantity' => '1',
                    'unit_price' => '250.00',
                    'tax_rate_override' => '0.1800',
                ],
            ],
        ], $overrides);
    }

    public function testConcurrentIdempotencyRaceReplayAndConflict(): void
    {
        $headers = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-resilience',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-race-1',
            'Idempotency-Key' => 'idem-race-key-001',
        ];
        $payload = $this->makePayload('idem-race-key-001');

        $first = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $first->assertStatus(201);
        $firstChecksum = (string) $first->json('audit_checksum');

        // Simulated concurrent replay with exact same payload -> 200 idempotent replay
        $replay = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $replay->assertStatus(200);
        self::assertSame($firstChecksum, $replay->json('audit_checksum'));

        // Only 1 row persisted under the unique (tenant_id, idempotency_key) constraint
        self::assertSame(
            1,
            MultiCurrencyTaxState::query()
                ->forTenant('tenant-resilience')
                ->where('idempotency_key', 'idem-race-key-001')
                ->count()
        );

        // Concurrent race with mutated payload under same key -> 409 conflict
        $conflict = $this->withHeaders($headers)->postJson(
            self::BASE_URI,
            $this->makePayload('idem-race-key-001', ['fx_rate_override' => '86.00000000'])
        );
        $conflict->assertStatus(409);
    }

    public function testRepositoryAtomicTransitionOptimisticLockConflictAndModelScopes(): void
    {
        $headers = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-resilience',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-lock-1',
            'Idempotency-Key' => 'idem-lock-001',
        ];

        $created = $this->withHeaders($headers)->postJson(self::BASE_URI, $this->makePayload('idem-lock-001'));
        $created->assertStatus(201);
        $executionId = (string) ($created->json('execution_id') ?? $created->json('id') ?? '');

        // Verify MultiCurrencyTaxState::scopeForTenant() & getDecodedPayload()
        $model = MultiCurrencyTaxState::query()
            ->forTenant('tenant-resilience')
            ->where('execution_id', $executionId)
            ->first();
        self::assertInstanceOf(MultiCurrencyTaxState::class, $model);

        $decoded = $model->getDecodedPayload();
        self::assertIsArray($decoded);
        self::assertNotEmpty($decoded);

        // Zero rows visible for another tenant via scopeForTenant()
        self::assertNull(
            MultiCurrencyTaxState::query()
                ->forTenant('tenant-other-isolated')
                ->where('execution_id', $executionId)
                ->first()
        );

        /** @var MultiCurrencyTaxStateRepository $repository */
        $repository = $this->app->make(MultiCurrencyTaxStateRepository::class);

        // Valid atomicTransition succeeds and bumps version
        $updated = $repository->atomicTransition(
            'tenant-resilience',
            $executionId,
            1,
            [
                'status' => 'SETTLED',
                'payload_json' => json_encode($decoded, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                'previous_checksum' => $model->audit_checksum,
                'audit_checksum' => hash('sha256', 'chained-1'),
                'degraded_fallback_used' => false,
            ]
        );
        self::assertSame('SETTLED', $updated->status);
        self::assertSame(2, (int) $updated->version);

        // Stale expected_version throws 409 OPTIMISTIC_LOCK_CONFLICT
        try {
            $repository->atomicTransition(
                'tenant-resilience',
                $executionId,
                1,
                [
                    'status' => 'ARCHIVED',
                    'payload_json' => json_encode($decoded, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                    'previous_checksum' => $updated->audit_checksum,
                    'audit_checksum' => hash('sha256', 'chained-stale'),
                    'degraded_fallback_used' => false,
                ]
            );
            self::fail('Expected DomainException OPTIMISTIC_LOCK_CONFLICT.');
        } catch (DomainException $e) {
            self::assertSame('OPTIMISTIC_LOCK_CONFLICT', $e->getErrorCode());
            self::assertSame(409, $e->getHttpStatus());
        }
    }

    public function testChaosDegradedSidecarFallbackUnder500msAndTransitionSetsDegradedFlag(): void
    {
        // Bind degraded adapter into service container
        $degradedAdapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_DEGRADED,
        ]);
        $this->app->instance(MultiCurrencyAutomatedTaxGstAdapter::class, $degradedAdapter);
        $this->app->forgetInstance(\App\Http\Controllers\MultiCurrencyTaxController::class);
        foreach ($this->app->make('router')->getRoutes()->getRoutes() as $route) {
            $route->flushController();
        }

        $start = microtime(true);
        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-resilience',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-chaos-1',
            'Idempotency-Key' => 'idem-chaos-001',
        ])->postJson(self::BASE_URI, $this->makePayload('idem-chaos-001'));
        $elapsedMs = (microtime(true) - $start) * 1000.0;

        self::assertLessThan(500.0, $elapsedMs);
        self::assertTrue(in_array($response->getStatusCode(), [200, 201], true));
        self::assertSame('DEGRADED_FALLBACK', $response->json('status'));
        self::assertTrue((bool) $response->json('degraded_fallback_used'));
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $response->json('error_envelope.code'));

        // Also test transitioning a normal L1 execution into DEGRADED_FALLBACK updates degraded_fallback_used = true
        $l1Adapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_STANDALONE_L1,
        ]);
        $this->app->instance(MultiCurrencyAutomatedTaxGstAdapter::class, $l1Adapter);
        $this->app->forgetInstance(\App\Http\Controllers\MultiCurrencyTaxController::class);
        foreach ($this->app->make('router')->getRoutes()->getRoutes() as $route) {
            $route->flushController();
        }

        $normalCreate = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-resilience',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-normal-1',
            'Idempotency-Key' => 'idem-normal-to-deg-1',
        ])->postJson(self::BASE_URI, $this->makePayload('idem-normal-to-deg-1'));
        $normalCreate->assertStatus(201);
        $executionId = (string) ($normalCreate->json('execution_id') ?? $normalCreate->json('id') ?? '');

        $transition = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-resilience',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-normal-to-deg-2',
        ])->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'target_state' => 'DEGRADED_FALLBACK',
            'expected_version' => 1,
            'reason' => 'Sidecar outage failover',
        ]);

        $transition->assertStatus(200);
        self::assertSame('DEGRADED_FALLBACK', $transition->json('status'));
        self::assertTrue((bool) $transition->json('degraded_fallback_used'));

        $persisted = MultiCurrencyTaxState::query()
            ->forTenant('tenant-resilience')
            ->where('execution_id', $executionId)
            ->first();
        self::assertNotNull($persisted);
        self::assertTrue((bool) $persisted->degraded_fallback_used);
    }
}
