<?php

declare(strict_types=1);

namespace Tests\Production\Batch14;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch14\Controllers\F70PricingSimulatorController;
use App\Production\Batch14\Repositories\F70PricingSimulatorRepository;
use App\Production\Batch14\Services\F70PricingSimulatorService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F70PricingSimulatorTest extends TestCase
{
    private Capsule $capsule;
    private F70PricingSimulatorController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f70_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f70_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f70_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch14-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('s', 32)));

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
        $batch14Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001401_create_prod_batch14_tables.php';
        $batch14Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f70_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f70_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f70_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F70PricingSimulatorService(new F70PricingSimulatorRepository(), $this->resilience);
        $this->controller = new F70PricingSimulatorController(new InvoiseAuthGuard(), $service);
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
            'simulation_id' => 'sim_q4_2026_01',
            'currency' => 'USD',
            'current_unit_price_cents' => 100,
            'draft_unit_price_cents' => 125,
            'elasticity_band_bps' => 1000,
            'customers' => [
                ['customer_id' => 'cust_acme', 'usage_units_90d' => 1000],
                ['customer_id' => 'cust_globex', 'usage_units_90d' => 0],
                ['customer_id' => 'cust_initech', 'usage_units_90d' => 400],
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

    public function test_execute_computes_customer_level_diff_elastic_band_and_read_only_sandbox(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f70-001',
        ];
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload(), $headers));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('simulation_completed', $body['data']['status']);

        $result = $body['data']['result'];
        $this->assertTrue($result['sandbox_read_only']);
        $this->assertFalse($result['degraded_fallback_used']);
        $this->assertSame(140000, $result['total_current_revenue_cents']);
        $this->assertSame(175000, $result['total_draft_revenue_cents']);
        $this->assertSame(35000, $result['total_delta_cents']);
        $this->assertSame(157500, $result['elastic_low_revenue_cents']);
        $this->assertSame(192500, $result['elastic_high_revenue_cents']);
        $this->assertSame(64, strlen((string) $result['simulation_sha256']));

        $diffs = $result['customer_diffs'];
        $this->assertCount(3, $diffs);
        $this->assertSame('cust_acme', $diffs[0]['customer_id']);
        $this->assertSame(100000, $diffs[0]['current_revenue_cents']);
        $this->assertSame(125000, $diffs[0]['draft_revenue_cents']);
        $this->assertSame(25000, $diffs[0]['delta_cents']);
        $this->assertSame(2500, $diffs[0]['delta_bps']);

        $this->assertSame('cust_globex', $diffs[1]['customer_id']);
        $this->assertSame(0, $diffs[1]['current_revenue_cents']);
        $this->assertSame(0, $diffs[1]['draft_revenue_cents']);
        $this->assertSame(0, $diffs[1]['delta_cents']);
        $this->assertSame(0, $diffs[1]['delta_bps']);

        $this->assertSame('cust_initech', $diffs[2]['customer_id']);
        $this->assertSame(40000, $diffs[2]['current_revenue_cents']);
        $this->assertSame(50000, $diffs[2]['draft_revenue_cents']);
        $this->assertSame(10000, $diffs[2]['delta_cents']);
        $this->assertSame(2500, $diffs[2]['delta_bps']);
    }

    public function test_idempotent_replay_returns_200_with_same_record_id(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f70-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_empty_customers_and_invalid_prices_with_400(): void
    {
        $emptyCustomers = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload([
            'customers' => [],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f70-empty-cust',
        ]));
        $this->assertSame(400, $emptyCustomers->getStatusCode());
        $this->assertStringContainsString('INVALID_SIMULATION_INPUT', (string) $emptyCustomers->getContent());
        $this->assertStringContainsString('no-store', (string) $emptyCustomers->headers->get('Cache-Control'));

        $invalidPrice = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload([
            'draft_unit_price_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f70-bad-price',
        ]));
        $this->assertSame(400, $invalidPrice->getStatusCode());
        $this->assertStringContainsString('INVALID_SIMULATION_INPUT', (string) $invalidPrice->getContent());

        $invalidBand = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload([
            'elasticity_band_bps' => 5001,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f70-bad-band',
        ]));
        $this->assertSame(400, $invalidBand->getStatusCode());
        $this->assertStringContainsString('INVALID_SIMULATION_INPUT', (string) $invalidBand->getContent());
    }

    public function test_optimistic_locking_409_and_list_update_flow(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f70-lock',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/pricing-simulator?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/pricing-simulator/' . $id, $this->validPayload([
            'expected_version' => 5,
            'draft_unit_price_cents' => 150,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $staleRes->headers->get('Cache-Control'));

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/pricing-simulator/' . $id, $this->validPayload([
            'expected_version' => 1,
            'draft_unit_price_cents' => 150,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(210000, $updated['data']['result']['total_draft_revenue_cents']);
    }

    public function test_cross_tenant_idor_returns_404_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f70-idor-del',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/pricing-simulator/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorShow->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorShow->headers->get('Cache-Control'));

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();
        $this->assertGreaterThan(0, $ledgerBefore);

        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/pricing-simulator/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $ledgerAfter = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();
        $this->assertSame($ledgerBefore, $ledgerAfter);

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/pricing-simulator/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_returns_aggregate_only_without_customer_breakdown(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f70-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_aggregate_only', $body['data']['status']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['sandbox_read_only']);
        $this->assertSame([], $body['data']['result']['customer_diffs']);
        $this->assertSame(140000, $body['data']['result']['total_current_revenue_cents']);
        $this->assertSame(175000, $body['data']['result']['total_draft_revenue_cents']);
        $this->assertSame(35000, $body['data']['result']['total_delta_cents']);
        $this->assertSame(157500, $body['data']['result']['elastic_low_revenue_cents']);
        $this->assertSame(192500, $body['data']['result']['elastic_high_revenue_cents']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pricing-simulator', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
