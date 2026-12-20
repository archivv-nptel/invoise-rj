<?php

declare(strict_types=1);

namespace Tests\Production\Batch12;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Controllers\F60RealtimeArrNrrController;
use App\Production\Batch12\Repositories\F60RealtimeArrNrrRepository;
use App\Production\Batch12\Services\F60RealtimeArrNrrService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F60RealtimeArrNrrTest extends TestCase
{
    private Capsule $capsule;
    private F60RealtimeArrNrrController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f60_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f60_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f60_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch12-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('q', 32)));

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
        $batch12Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001201_create_prod_batch12_tables.php';
        $batch12Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f60_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f60_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f60_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F60RealtimeArrNrrService(new F60RealtimeArrNrrRepository(), $this->resilience);
        $this->controller = new F60RealtimeArrNrrController(new InvoiseAuthGuard(), $service);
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
            'period_label' => '2026-12',
            'reporting_currency' => 'USD',
            'starting_mrr_cents' => 1000000,
            'new_mrr_cents' => 250000,
            'expansion_mrr_cents' => 150000,
            'contraction_mrr_cents' => 50000,
            'churn_mrr_cents' => 30000,
            'deferred_revenue_cents' => 4200000,
            'recognized_revenue_cents' => 1320000,
            'spot_fx_rate_micros' => 1085000,
            'constant_fx_rate_micros' => 1050000,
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

    public function test_execute_computes_audit_exact_arr_waterfall_nrr_grr_and_constant_currency_fx_variance(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-001',
        ];
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload(), $headers));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('computed', $body['data']['status']);

        $result = $body['data']['result'];
        // ending_mrr = 1000000 + 250000 + 150000 - 50000 - 30000 = 1320000
        // ending_arr = 1320000 * 12 = 15840000
        // spot_reporting_arr = intdiv(15840000 * 1085000 + 500000, 1000000) = 17186400
        // constant_currency_arr = intdiv(15840000 * 1050000 + 500000, 1000000) = 16632000
        // fx_variance_arr = 17186400 - 16632000 = 554400
        // nrr_bps = intdiv((1000000 + 150000 - 50000 - 30000) * 10000, 1000000) = 10700
        // grr_bps = intdiv((1000000 - 50000 - 30000) * 10000, 1000000) = 9200
        $this->assertSame(1320000, $result['ending_mrr_cents']);
        $this->assertSame(15840000, $result['ending_arr_cents']);
        $this->assertSame(17186400, $result['spot_reporting_arr_cents']);
        $this->assertSame(16632000, $result['constant_currency_arr_cents']);
        $this->assertSame(554400, $result['fx_variance_arr_cents']);
        $this->assertTrue($result['fx_reconciliation_performed']);
        $this->assertSame(10700, $result['nrr_bps']);
        $this->assertSame(9200, $result['grr_bps']);
        $this->assertSame(4200000, $result['deferred_revenue_cents']);
        $this->assertSame(1320000, $result['recognized_revenue_cents']);
        $this->assertSame(300, $result['sla']['target_ms']);
        $this->assertTrue($result['sla']['sla_met']);
        $this->assertSame(64, strlen((string) $result['arr_bridge_sha256']));
        $this->assertSame('com.meridian.r20.real_time_saas_arr_nrr_deferred_rev_engine.v1', $body['event']['type']);
    }

    public function test_idempotent_replay_returns_200_with_same_record_id(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_invalid_mrr_movements_and_inputs_with_400(): void
    {
        $exceedRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload([
            'starting_mrr_cents' => 100000,
            'contraction_mrr_cents' => 60000,
            'churn_mrr_cents' => 50000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-bad-sum',
        ]));
        $this->assertSame(400, $exceedRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $exceedRes->headers->get('Cache-Control'));
        $this->assertStringContainsString('INVALID_MRR_MOVEMENTS', (string) $exceedRes->getContent());

        $badPeriodRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload([
            'period_label' => '2026-13',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-bad-period',
        ]));
        $this->assertSame(400, $badPeriodRes->getStatusCode());
        $this->assertStringContainsString('INVALID_MRR_MOVEMENTS', (string) $badPeriodRes->getContent());

        $badFxRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload([
            'constant_fx_rate_micros' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-bad-fx',
        ]));
        $this->assertSame(400, $badFxRes->getStatusCode());
        $this->assertStringContainsString('INVALID_MRR_MOVEMENTS', (string) $badFxRes->getContent());
    }

    public function test_optimistic_locking_returns_409_on_stale_version_and_updates_on_match(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-lock',
        ]));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/realtime-arr-nrr/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $staleRes->headers->get('Cache-Control'));

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/realtime-arr-nrr/' . $id, $this->validPayload([
            'expected_version' => 1,
            'expansion_mrr_cents' => 200000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $updRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(1370000, $updated['data']['result']['ending_mrr_cents']);
    }

    public function test_cross_tenant_idor_returns_404_and_list_is_scoped(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-idor',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/realtime-arr-nrr/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorShow->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorShow->headers->get('Cache-Control'));

        $betaList = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/realtime-arr-nrr', [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]));
        $this->assertSame(200, $betaList->getStatusCode());
        /** @var array<string, mixed> $betaBody */
        $betaBody = json_decode((string) $betaList->getContent(), true);
        $this->assertSame(0, $betaBody['count']);
    }

    public function test_delete_soft_deletes_without_quota_ledger_refund_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-del',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/realtime-arr-nrr/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $delRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDelShow = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/realtime-arr-nrr/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelShow->getStatusCode());

        $afterDelUpdate = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/realtime-arr-nrr/' . $id, $this->validPayload([
            'expected_version' => 1,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelUpdate->getStatusCode());
    }

    public function test_degraded_fallback_returns_snapshot_without_constant_currency_reconciliation(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/real-time-saas-arr-nrr-deferred-rev-engine', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f60-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_snapshot_only', $body['data']['status']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
        $this->assertFalse($body['data']['result']['fx_reconciliation_performed']);
        $this->assertNull($body['data']['result']['constant_currency_arr_cents']);
        $this->assertNull($body['data']['result']['fx_variance_arr_cents']);
        $this->assertSame(17186400, $body['data']['result']['spot_reporting_arr_cents']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/realtime-arr-nrr', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
