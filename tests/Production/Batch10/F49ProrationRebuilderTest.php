<?php

declare(strict_types=1);

namespace Tests\Production\Batch10;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Controllers\F49ProrationRebuilderController;
use App\Production\Batch10\Repositories\F49ProrationRebuilderRepository;
use App\Production\Batch10\Services\F49ProrationRebuilderService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F49ProrationRebuilderTest extends TestCase
{
    private Capsule $capsule;
    private F49ProrationRebuilderController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f49_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f49_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f49_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch10-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('m', 32)));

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
            'id' => 'key_f49_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f49_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f49_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F49ProrationRebuilderService(new F49ProrationRebuilderRepository(), $this->resilience);
        $this->controller = new F49ProrationRebuilderController(new InvoiseAuthGuard(), $service);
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
            'subscription_id' => 'sub_ent_001',
            'currency' => 'USD',
            'period_start_ts' => 1764547200,
            'period_end_ts' => 1767225600,
            'change_ts' => 1765886400,
            'old_plan_cents' => 10000,
            'new_plan_cents' => 25000,
            'period_closed' => false,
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

    public function test_execute_exact_mid_cycle_upgrade_proration_and_idempotent_replay(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('prorated', $body1['data']['status']);
        $this->assertSame(2678400, $body1['data']['result']['total_seconds']);
        $this->assertSame(1339200, $body1['data']['result']['remaining_seconds']);
        $this->assertSame(5000, $body1['data']['result']['unused_old_credit_cents']);
        $this->assertSame(12500, $body1['data']['result']['new_plan_charge_cents']);
        $this->assertSame(7500, $body1['data']['result']['net_delta_cents']);
        $this->assertFalse($body1['data']['result']['credit_note_issued']);
        $this->assertNull($body1['data']['result']['credit_note_id']);
        $this->assertSame(F49ProrationRebuilderService::EVENT_TYPE, $body1['event']['type']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_closed_period_and_downgrade_emit_immutable_credit_memo(): void
    {
        $closedRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'period_closed' => true,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-closed',
        ]));
        $this->assertSame(201, $closedRes->getStatusCode());
        /** @var array<string, mixed> $closedBody */
        $closedBody = json_decode((string) $closedRes->getContent(), true);
        $this->assertSame('credit_memo_issued', $closedBody['data']['status']);
        $this->assertTrue($closedBody['data']['result']['credit_note_issued']);
        $this->assertFalse($closedBody['data']['result']['closed_period_mutated']);
        $this->assertStringStartsWith('cn_', (string) $closedBody['data']['result']['credit_note_id']);
        $this->assertSame(64, strlen((string) $closedBody['data']['result']['credit_note_sha256']));

        // Downgrade with half-up integer rounding verification
        $downgradeRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'period_start_ts' => 1000,
            'period_end_ts' => 1003,
            'change_ts' => 1002,
            'old_plan_cents' => 100,
            'new_plan_cents' => 50,
            'period_closed' => false,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-downgrade',
        ]));
        $this->assertSame(201, $downgradeRes->getStatusCode());
        /** @var array<string, mixed> $downBody */
        $downBody = json_decode((string) $downgradeRes->getContent(), true);
        $this->assertSame('credit_memo_issued', $downBody['data']['status']);
        $this->assertTrue($downBody['data']['result']['credit_note_issued']);
        $this->assertSame(33, $downBody['data']['result']['unused_old_credit_cents']);
        $this->assertSame(17, $downBody['data']['result']['new_plan_charge_cents']);
        $this->assertSame(-16, $downBody['data']['result']['net_delta_cents']);
        $this->assertStringStartsWith('cn_', (string) $downBody['data']['result']['credit_note_id']);
    }

    public function test_rejects_inverted_and_out_of_window_timestamps_with_400(): void
    {
        $invertedRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'period_start_ts' => 1767225600,
            'period_end_ts' => 1764547200,
            'change_ts' => 1765886400,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-inverted',
        ]));
        $this->assertSame(400, $invertedRes->getStatusCode());
        /** @var array<string, mixed> $invBody */
        $invBody = json_decode((string) $invertedRes->getContent(), true);
        $this->assertSame('INVALID_PRORATION_WINDOW', $invBody['error']['code']);

        $beforeStartRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'change_ts' => 1764547199,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-before',
        ]));
        $this->assertSame(400, $beforeStartRes->getStatusCode());

        $afterEndRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'change_ts' => 1767225601,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-after',
        ]));
        $this->assertSame(400, $afterEndRes->getStatusCode());
    }

    public function test_rejects_invalid_currency_subscription_and_negative_plan_amounts(): void
    {
        $badCurrency = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'currency' => 'US',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-curr',
        ]));
        $this->assertSame(400, $badCurrency->getStatusCode());

        $badSub = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'subscription_id' => '!',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-sub',
        ]));
        $this->assertSame(400, $badSub->getStatusCode());

        $negPlan = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'old_plan_cents' => -500,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-neg',
        ]));
        $this->assertSame(400, $negPlan->getStatusCode());
    }

    public function test_optimistic_locking_409_and_valid_update_200(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-lock',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/proration-rebuilder/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/proration-rebuilder/' . $id, $this->validPayload([
            'expected_version' => 1,
            'new_plan_cents' => 30000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(10000, $updated['data']['result']['net_delta_cents']);
    }

    public function test_cross_tenant_idor_returns_404(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-idor',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/proration-rebuilder/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorShow->getStatusCode());

        $idorDel = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/proration-rebuilder/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorDel->getStatusCode());
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-del',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $this->assertGreaterThan(0, $ledgerBefore);

        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/proration-rebuilder/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/proration-rebuilder/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/proration-rebuilder', $this->validPayload([
            'period_closed' => true,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f49-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_draft_diff', $body['data']['status']);
        $this->assertTrue($body['data']['result']['draft_diff_only']);
        $this->assertFalse($body['data']['result']['closed_period_mutated']);
        $this->assertFalse($body['data']['result']['credit_note_issued']);
        $this->assertNull($body['data']['result']['credit_note_id']);
    }
}
