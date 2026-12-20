<?php

declare(strict_types=1);

namespace Tests\Production\Batch15;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Controllers\F74CreditLimitRiskController;
use App\Production\Batch15\Repositories\F74CreditLimitRiskRepository;
use App\Production\Batch15\Services\F74CreditLimitRiskService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F74CreditLimitRiskTest extends TestCase
{
    private Capsule $capsule;
    private F74CreditLimitRiskController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f74_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f74_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f74_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch15-test-signing-secret-0123456789abcdef');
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
        $batch15Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001501_create_prod_batch15_tables.php';
        $batch15Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f74_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f74_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f74_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F74CreditLimitRiskService(new F74CreditLimitRiskRepository(), $this->resilience);
        $this->controller = new F74CreditLimitRiskController(new InvoiseAuthGuard(), $service);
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
            'account_id' => 'acct_enterprise_01',
            'currency' => 'USD',
            'payment_terms' => 'net_30',
            'credit_limit_cents' => 1000000,
            'current_ar_exposure_cents' => 600000,
            'pending_order_cents' => 300000,
            'is_vip' => false,
            'vip_grace_buffer_bps' => 1000,
            'finance_override_approved' => false,
            'finance_override_actor_id' => '',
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

    public function test_within_credit_limit_allows_order_without_alert_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f74-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('within_credit_limit', $body1['data']['status']);
        $this->assertTrue($body1['data']['result']['order_allowed']);
        $this->assertFalse($body1['data']['result']['hold_alert_triggered']);
        $this->assertSame(900000, $body1['data']['result']['projected_exposure_cents']);
        $this->assertSame(9000, $body1['data']['result']['utilization_bps']);
        $this->assertSame(0, $body1['data']['result']['grace_buffer_cents']);
        $this->assertSame(1000000, $body1['data']['result']['effective_cap_cents']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_exceeding_credit_limit_blocks_order_and_triggers_hold_alert(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload([
            'current_ar_exposure_cents' => 800000,
            'pending_order_cents' => 300000,
            'payment_terms' => 'net_60',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f74-block',
        ]));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('credit_hold_blocked', $body['data']['status']);
        $this->assertFalse($body['data']['result']['order_allowed']);
        $this->assertTrue($body['data']['result']['hold_alert_triggered']);
        $this->assertSame(1100000, $body['data']['result']['projected_exposure_cents']);
        $this->assertSame(11000, $body['data']['result']['utilization_bps']);
    }

    public function test_vip_grace_buffer_allows_order_and_triggers_alert(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload([
            'current_ar_exposure_cents' => 800000,
            'pending_order_cents' => 280000,
            'is_vip' => true,
            'vip_grace_buffer_bps' => 1000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f74-vip',
        ]));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('vip_grace_buffer_applied', $body['data']['status']);
        $this->assertTrue($body['data']['result']['order_allowed']);
        $this->assertTrue($body['data']['result']['hold_alert_triggered']);
        $this->assertTrue($body['data']['result']['vip_grace_applied']);
        $this->assertSame(100000, $body['data']['result']['grace_buffer_cents']);
        $this->assertSame(1100000, $body['data']['result']['effective_cap_cents']);
    }

    public function test_finance_override_logs_actor_and_allows_order(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload([
            'current_ar_exposure_cents' => 900000,
            'pending_order_cents' => 400000,
            'payment_terms' => 'net_90',
            'finance_override_approved' => true,
            'finance_override_actor_id' => 'cfo_user_42',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f74-override',
        ]));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('finance_override_approved', $body['data']['status']);
        $this->assertTrue($body['data']['result']['order_allowed']);
        $this->assertTrue($body['data']['result']['hold_alert_triggered']);
        $this->assertTrue($body['data']['result']['finance_override_logged']);
        $this->assertSame('cfo_user_42', $body['data']['result']['finance_override_actor_id']);
    }

    public function test_rejects_finance_override_without_actor_id_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload([
            'finance_override_approved' => true,
            'finance_override_actor_id' => '   ',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f74-no-actor',
        ]));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('FINANCE_OVERRIDE_ACTOR_REQUIRED', (string) $res->getContent());
    }

    public function test_rejects_invalid_credit_risk_inputs_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload([
            'payment_terms' => 'net_120',
            'vip_grace_buffer_bps' => 3000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f74-invalid',
        ]));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('INVALID_CREDIT_RISK_INPUT', (string) $res->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f74-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/credit-limit-risk?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/credit-limit-risk/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/credit-limit-risk/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/credit-limit-risk/' . $id, $this->validPayload([
            'expected_version' => 1,
            'pending_order_cents' => 450000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame('credit_hold_blocked', $updated['data']['status']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/credit-limit-risk/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/credit-limit-risk/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/credit-limit-risk', $this->validPayload([
            'current_ar_exposure_cents' => 800000,
            'pending_order_cents' => 250000,
            'is_vip' => true,
            'vip_grace_buffer_bps' => 1000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f74-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_conservative_credit_hold', $body['data']['status']);
        $this->assertFalse($body['data']['result']['order_allowed']);
        $this->assertTrue($body['data']['result']['hold_alert_triggered']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
    }
}
