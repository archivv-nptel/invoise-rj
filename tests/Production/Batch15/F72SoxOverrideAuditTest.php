<?php

declare(strict_types=1);

namespace Tests\Production\Batch15;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Controllers\F72SoxOverrideAuditController;
use App\Production\Batch15\Repositories\F72SoxOverrideAuditRepository;
use App\Production\Batch15\Services\F72SoxOverrideAuditService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F72SoxOverrideAuditTest extends TestCase
{
    private Capsule $capsule;
    private F72SoxOverrideAuditController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f72_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f72_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f72_viewer_key_0003';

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
            'id' => 'key_f72_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f72_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f72_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F72SoxOverrideAuditService(new F72SoxOverrideAuditRepository(), $this->resilience);
        $this->controller = new F72SoxOverrideAuditController(new InvoiseAuthGuard(), $service);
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
            'override_id' => 'ovr_2026_001',
            'invoice_id' => 'inv_9001',
            'currency' => 'USD',
            'override_amount_cents' => -15000,
            'requester_id' => 'usr_billing_ops_1',
            'approver_id' => 'usr_controller_2',
            'reason_code' => 'credit_memo',
            'break_glass_urgent' => false,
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

    public function test_execute_dual_approved_worm_hash_chain_and_replay(): void
    {
        $headers1 = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload(), $headers1));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('worm_dual_approved', $body1['data']['status']);
        $this->assertTrue($body1['data']['result']['dual_signed']);
        $this->assertFalse($body1['data']['result']['break_glass_logged']);
        $this->assertTrue($body1['data']['result']['sox_404_compliant']);
        $expectedHash1 = hash('sha256', 'genesis|tenant-alpha|ovr_2026_001|inv_9001|-15000|usr_billing_ops_1|usr_controller_2');
        $this->assertSame($expectedHash1, $body1['data']['result']['worm_entry_hash']);

        $resReplay = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload(), $headers1));
        $this->assertSame(200, $resReplay->getStatusCode());
        /** @var array<string, mixed> $bodyReplay */
        $bodyReplay = json_decode((string) $resReplay->getContent(), true);
        $this->assertTrue($bodyReplay['replayed']);
        $this->assertSame($body1['data']['id'], $bodyReplay['data']['id']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload([
            'override_id' => 'ovr_2026_002',
            'invoice_id' => 'inv_9002',
            'override_amount_cents' => 25000,
            'reason_code' => 'rate_adjustment',
            'prior_worm_hash' => $expectedHash1,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-002',
        ]));
        $this->assertSame(201, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $expectedHash2 = hash('sha256', $expectedHash1 . '|tenant-alpha|ovr_2026_002|inv_9002|25000|usr_billing_ops_1|usr_controller_2');
        $this->assertSame($expectedHash2, $body2['data']['result']['worm_entry_hash']);
    }

    public function test_break_glass_urgent_credit_logs_single_actor_override(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload([
            'requester_id' => 'usr_oncall_1',
            'approver_id' => 'usr_oncall_1',
            'reason_code' => 'urgent_credit',
            'break_glass_urgent' => true,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-bg',
        ]));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('break_glass_override_logged', $body['data']['status']);
        $this->assertFalse($body['data']['result']['dual_signed']);
        $this->assertTrue($body['data']['result']['break_glass_logged']);
        $this->assertTrue($body['data']['result']['sox_404_compliant']);
    }

    public function test_rejects_self_approval_without_break_glass_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload([
            'requester_id' => 'usr_same_actor',
            'approver_id' => 'usr_same_actor',
            'break_glass_urgent' => false,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-self',
        ]));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('DUAL_APPROVAL_REQUIRED', (string) $res->getContent());
    }

    public function test_rejects_invalid_reason_code_or_zero_amount_with_400(): void
    {
        $badReason = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload([
            'reason_code' => 'unapproved_reason',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-bad-reason',
        ]));
        $this->assertSame(400, $badReason->getStatusCode());
        $this->assertStringContainsString('INVALID_OVERRIDE_INPUT', (string) $badReason->getContent());

        $zeroAmount = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload([
            'override_amount_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-zero',
        ]));
        $this->assertSame(400, $zeroAmount->getStatusCode());
        $this->assertStringContainsString('INVALID_OVERRIDE_INPUT', (string) $zeroAmount->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_list(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/sox-override-audit?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/sox-override-audit/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/sox-override-audit/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/sox-override-audit/' . $id, $this->validPayload([
            'expected_version' => 1,
            'reason_code' => 'write_off',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-del',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/sox-override-audit/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/sox-override-audit/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sox-override-audit', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f72-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_worm_staged', $body['data']['status']);
    }
}
