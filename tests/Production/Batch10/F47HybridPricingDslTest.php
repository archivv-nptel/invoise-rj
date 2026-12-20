<?php

declare(strict_types=1);

namespace Tests\Production\Batch10;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Controllers\F47HybridPricingDslController;
use App\Production\Batch10\Repositories\F47HybridPricingDslRepository;
use App\Production\Batch10\Services\F47HybridPricingDslService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F47HybridPricingDslTest extends TestCase
{
    private Capsule $capsule;
    private F47HybridPricingDslController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f47_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f47_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f47_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch10-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('n', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $app = new Application();
        $app->instance('db', $this->capsule->getDatabaseManager());
        $app->instance('db.schema', $this->capsule->schema());
        Facade::setFacadeApplication($app);
        Facade::clearResolvedInstances();

        $apiKeysMigration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000001_create_invoise_api_keys_table.php';
        $apiKeysMigration->up();
        $batch1Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000101_create_prod_batch1_tables.php';
        $batch1Migration->up();
        $batch10Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001001_create_prod_batch10_tables.php';
        $batch10Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f47_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f47_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f47_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F47HybridPricingDslService(new F47HybridPricingDslRepository(), $this->resilience);
        $this->controller = new F47HybridPricingDslController(new InvoiseAuthGuard(), $service);
    }

    protected function tearDown(): void
    {
        putenv('INVOISE_SIGNING_SECRET');
        putenv('INVOISE_ENCRYPTION_KEY');
        Facade::clearResolvedInstances();
        parent::tearDown();
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => 'internal.core.v1',
            'plan_id' => 'enterprise_hybrid_v1',
            'rate_card_version' => '2026.12.1',
            'currency' => 'USD',
            'seats' => 10,
            'seat_unit_price_cents' => 2500,
            'usage_units' => 1500,
            'min_commit_cents' => 50000,
            'tiers' => [
                ['up_to' => 1000, 'unit_price_cents' => 10],
                ['up_to' => 2000, 'unit_price_cents' => 8],
                ['up_to' => null, 'unit_price_cents' => 5],
            ],
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, string $uri, array $body = [], array $headers = []): Request
    {
        $request = Request::create($uri, $method, $body);
        foreach ($headers as $k => $v) {
            $request->headers->set($k, $v);
        }

        return $request;
    }

    public function test_execute_rates_graduated_tiers_with_min_commit_true_up_and_hash(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f47-001',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('rated', $body['data']['status']);
        $result = $body['data']['result'];

        // seats: 10 * 2500 = 25000
        // usage: 1000 * 10 + 500 * 8 = 10000 + 4000 = 14000
        // raw_subtotal = 39000, min_commit = 50000 => gross = 50000, true_up = 11000
        $this->assertSame(25000, $result['seat_subtotal_cents']);
        $this->assertSame(14000, $result['usage_subtotal_cents']);
        $this->assertSame(39000, $result['raw_subtotal_cents']);
        $this->assertSame(50000, $result['gross_total_cents']);
        $this->assertSame(11000, $result['commit_true_up_cents']);
        $this->assertTrue($result['graduated_tiers_evaluated']);
        $this->assertCount(3, $result['tier_breakdown']);
        $this->assertSame(64, strlen((string) $result['rate_card_sha256']));
        $this->assertSame(F47HybridPricingDslService::EVENT_TYPE, $body['event']['type']);
    }

    public function test_execute_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f47-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload(['usage_units' => 3500]),
            $headers,
        ));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        // seats 25000 + (1000*10 + 1000*8 + 1500*5 = 25500) = 50500 > 50000 min_commit
        $this->assertSame(50500, $body1['data']['result']['gross_total_cents']);
        $this->assertSame(0, $body1['data']['result']['commit_true_up_cents']);

        $res2 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload(['usage_units' => 3500]),
            $headers,
        ));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_non_monotonic_and_misordered_unbounded_tiers(): void
    {
        $nonMonotonic = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload([
                'tiers' => [
                    ['up_to' => 1000, 'unit_price_cents' => 10],
                    ['up_to' => 1000, 'unit_price_cents' => 8],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f47-nonmono',
            ],
        ));
        $this->assertSame(400, $nonMonotonic->getStatusCode());
        $this->assertStringContainsString('INVALID_TIER_BOUNDS', (string) $nonMonotonic->getContent());

        $misorderedUnbounded = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload([
                'tiers' => [
                    ['up_to' => null, 'unit_price_cents' => 10],
                    ['up_to' => 2000, 'unit_price_cents' => 8],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f47-unbounded',
            ],
        ));
        $this->assertSame(400, $misorderedUnbounded->getStatusCode());
        $this->assertStringContainsString('INVALID_TIER_BOUNDS', (string) $misorderedUnbounded->getContent());
    }

    public function test_optimistic_locking_and_cross_tenant_idor(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f47-crud',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/hybrid-pricing-dsl/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/hybrid-pricing-dsl/' . $id,
            $this->validPayload(['expected_version' => 7]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/hybrid-pricing-dsl/' . $id,
            $this->validPayload(['expected_version' => 1, 'seats' => 25]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(62500, $updated['data']['result']['seat_subtotal_cents']);
        $this->assertSame(76500, $updated['data']['result']['gross_total_cents']);

        $listRes = $this->controller->index($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/hybrid-pricing-dsl?limit=10',
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f47-del',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            '/api/v2/invoise_rj/hybrid-pricing-dsl/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDelShow = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/hybrid-pricing-dsl/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDelShow->getStatusCode());

        $afterDelUpdate = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/hybrid-pricing-dsl/' . $id,
            $this->validPayload(['expected_version' => 1]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDelUpdate->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload(),
            [
                'X-Tenant-Id' => 'tenant-alpha',
                'X-Actor-Roles' => 'admin',
            ],
        ));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/hybrid-pricing-dsl',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f47-degraded',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_flat_estimate', $body['data']['status']);
        // Flat fallback: 1500 * 10 = 15000 usage + 25000 seats = 40000 < 50000 min_commit
        $this->assertFalse($body['data']['result']['graduated_tiers_evaluated']);
        $this->assertSame(15000, $body['data']['result']['usage_subtotal_cents']);
        $this->assertSame(50000, $body['data']['result']['gross_total_cents']);
        $this->assertSame(10000, $body['data']['result']['commit_true_up_cents']);
        $this->assertSame([], $body['data']['result']['tier_breakdown']);
    }
}
