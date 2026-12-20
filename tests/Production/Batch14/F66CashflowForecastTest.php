<?php

declare(strict_types=1);

namespace Tests\Production\Batch14;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch14\Controllers\F66CashflowForecastController;
use App\Production\Batch14\Repositories\F66CashflowForecastRepository;
use App\Production\Batch14\Services\F66CashflowForecastService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F66CashflowForecastTest extends TestCase
{
    private Capsule $capsule;
    private F66CashflowForecastController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f66_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f66_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f66_viewer_key_0003';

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
            'id' => 'key_f66_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f66_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f66_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F66CashflowForecastService(new F66CashflowForecastRepository(), $this->resilience);
        $this->controller = new F66CashflowForecastController(new InvoiseAuthGuard(), $service);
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
            'forecast_id' => 'fc_2026_01',
            'currency' => 'USD',
            'industry_prior_late_days' => 7,
            'invoices' => [
                ['invoice_id' => 'inv_1', 'client_id' => 'cli_a', 'amount_cents' => 250000, 'days_until_due' => 15, 'historical_avg_late_days' => 5],
                ['invoice_id' => 'inv_2', 'client_id' => 'cli_new', 'amount_cents' => 120000, 'days_until_due' => 30, 'historical_avg_late_days' => null],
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

    public function test_execute_forecasts_90d_buckets_with_industry_prior_fallback_and_replay(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f66-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/cashflow-forecast', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('forecast_generated', $body1['data']['status']);
        $this->assertSame(370000, $body1['data']['result']['total_open_ar_cents']);
        $this->assertSame(250000, $body1['data']['result']['buckets']['d0_30_cents']);
        $this->assertSame(120000, $body1['data']['result']['buckets']['d31_60_cents']);
        $this->assertSame(1, $body1['data']['result']['used_industry_prior_count']);
        $this->assertTrue($body1['data']['result']['mape_target_met']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/cashflow-forecast', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_empty_invoices_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/cashflow-forecast', $this->validPayload([
            'invoices' => [],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f66-empty',
        ]));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('INVALID_FORECAST_INPUT', (string) $res->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/cashflow-forecast', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f66-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/cashflow-forecast/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/cashflow-forecast/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/cashflow-forecast/' . $id, $this->validPayload([
            'expected_version' => 1,
            'industry_prior_late_days' => 10,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/cashflow-forecast/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/cashflow-forecast/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/cashflow-forecast', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/cashflow-forecast', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/cashflow-forecast', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f66-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_industry_prior_only', $body['data']['status']);
        $this->assertSame(2, $body['data']['result']['used_industry_prior_count']);
    }
}
