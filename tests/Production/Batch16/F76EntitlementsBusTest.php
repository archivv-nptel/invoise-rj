<?php

declare(strict_types=1);

namespace Tests\Production\Batch16;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Controllers\F76EntitlementsBusController;
use App\Production\Batch16\Repositories\F76EntitlementsBusRepository;
use App\Production\Batch16\Services\F76EntitlementsBusService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F76EntitlementsBusTest extends TestCase
{
    private Capsule $capsule;
    private F76EntitlementsBusController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f76_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f76_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f76_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch16-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('u', 32)));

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
        $batch16Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001601_create_prod_batch16_tables.php';
        $batch16Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f76_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f76_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f76_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F76EntitlementsBusService(new F76EntitlementsBusRepository(), $this->resilience);
        $this->controller = new F76EntitlementsBusController(new InvoiseAuthGuard(), $service);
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
            'payment_event_id' => 'pay_evt_2026_01',
            'subject_id' => 'org_meridian_42',
            'plan_tier' => 'enterprise',
            'entitlements' => ['ai_copilots', 'peppol_ubl', 'sox_audit'],
            'nats_sync_healthy' => true,
            'ttl_seconds' => 900,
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

    public function test_execute_issues_signed_hs256_entitlement_jwt_and_schedules_reconcile_on_sync_drop(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f76-sync',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('r22_rebac_synced', $body1['data']['status']);
        $this->assertFalse($body1['data']['result']['reconcile_scheduled']);

        $jwt = (string) $body1['data']['result']['entitlement_jwt'];
        $parts = explode('.', $jwt);
        $this->assertCount(3, $parts);
        $expectedSig = rtrim(strtr(base64_encode(hash_hmac('sha256', $parts[0] . '.' . $parts[1], TenantResilienceGuard::resolveSigningSecret(), true)), '+/', '-_'), '=');
        $this->assertTrue(hash_equals($expectedSig, $parts[2]));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);

        $dropRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload([
            'payment_event_id' => 'pay_evt_drop_02',
            'nats_sync_healthy' => false,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f76-drop',
        ]));
        $this->assertSame(201, $dropRes->getStatusCode());
        /** @var array<string, mixed> $dropBody */
        $dropBody = json_decode((string) $dropRes->getContent(), true);
        $this->assertSame('reconcile_queued_on_sync_drop', $dropBody['data']['status']);
        $this->assertTrue($dropBody['data']['result']['reconcile_scheduled']);
    }

    public function test_rejects_empty_entitlements_and_out_of_range_ttl_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload([
            'entitlements' => [],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f76-empty',
        ]));
        $this->assertSame(400, $res->getStatusCode());

        $ttlRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload([
            'ttl_seconds' => 10,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f76-ttl',
        ]));
        $this->assertSame(400, $ttlRes->getStatusCode());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f76-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/entitlements-bus/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/entitlements-bus/' . $id, $this->validPayload([
            'expected_version' => 8,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/entitlements-bus/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/entitlements-bus/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/entitlements-bus', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f76-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_local_entitlement_snapshot', $body['data']['status']);
    }
}
