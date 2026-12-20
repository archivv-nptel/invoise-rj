<?php

declare(strict_types=1);

namespace Tests\Production\Batch14;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch14\Controllers\F68RetainerBurndownController;
use App\Production\Batch14\Repositories\F68RetainerBurndownRepository;
use App\Production\Batch14\Services\F68RetainerBurndownService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F68RetainerBurndownTest extends TestCase
{
    private Capsule $capsule;
    private F68RetainerBurndownController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f68_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f68_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f68_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch14-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('b', 32)));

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
            'id' => 'key_f68_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f68_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f68_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F68RetainerBurndownService(new F68RetainerBurndownRepository(), $this->resilience);
        $this->controller = new F68RetainerBurndownController(new InvoiseAuthGuard(), $service);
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
            'contract_id' => 'ctr_retainer_01',
            'client_id' => 'cli_acme_01',
            'billing_mode' => 'retainer',
            'currency' => 'USD',
            'contract_cap_cents' => 1000000,
            'prior_drawn_cents' => 250000,
            'current_draw_cents' => 150000,
            'hourly_rate_cents' => 15000,
            'unbilled_hours_minutes' => 90,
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

    public function test_execute_normal_drawdown_computes_unbilled_hours_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f68-normal',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('retainer_burn_recorded', $body1['data']['status']);
        $this->assertSame(400000, $body1['data']['result']['total_drawn_cents']);
        $this->assertSame(600000, $body1['data']['result']['remaining_cap_cents']);
        $this->assertSame(0, $body1['data']['result']['overage_cents']);
        $this->assertSame(4000, $body1['data']['result']['burn_ratio_bps']);
        $this->assertFalse($body1['data']['result']['scope_creep_alert_triggered']);
        $this->assertFalse($body1['data']['result']['client_alert_dispatched']);
        $this->assertSame(22500, $body1['data']['result']['unbilled_hours_cents']);
        $this->assertSame(64, strlen((string) $body1['data']['result']['burn_log_sha256']));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_execute_triggers_scope_creep_alert_at_80_percent_burn(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload([
            'billing_mode' => 'milestone',
            'prior_drawn_cents' => 600000,
            'current_draw_cents' => 200000,
            'unbilled_hours_minutes' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f68-80pct',
        ]));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('scope_creep_80pct_alert', $body['data']['status']);
        $this->assertSame(800000, $body['data']['result']['total_drawn_cents']);
        $this->assertSame(200000, $body['data']['result']['remaining_cap_cents']);
        $this->assertSame(0, $body['data']['result']['overage_cents']);
        $this->assertSame(8000, $body['data']['result']['burn_ratio_bps']);
        $this->assertTrue($body['data']['result']['scope_creep_alert_triggered']);
        $this->assertTrue($body['data']['result']['client_alert_dispatched']);
        $this->assertSame(0, $body['data']['result']['unbilled_hours_cents']);
    }

    public function test_execute_cap_exceeded_bills_overage(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/milestone-progress-retainer-burn-down', $this->validPayload([
            'billing_mode' => 'progress',
            'prior_drawn_cents' => 900000,
            'current_draw_cents' => 250000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f68-overage',
        ]));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('cap_exceeded_overage_billed', $body['data']['status']);
        $this->assertSame(1150000, $body['data']['result']['total_drawn_cents']);
        $this->assertSame(0, $body['data']['result']['remaining_cap_cents']);
        $this->assertSame(150000, $body['data']['result']['overage_cents']);
        $this->assertSame(11500, $body['data']['result']['burn_ratio_bps']);
        $this->assertTrue($body['data']['result']['scope_creep_alert_triggered']);
        $this->assertTrue($body['data']['result']['client_alert_dispatched']);
    }

    public function test_rejects_prior_drawdown_exceeding_cap_and_invalid_inputs_with_400(): void
    {
        $exceeds = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload([
            'prior_drawn_cents' => 1000001,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f68-prior-exceeds',
        ]));
        $this->assertSame(400, $exceeds->getStatusCode());
        $this->assertStringContainsString('PRIOR_DRAWDOWN_EXCEEDS_CAP', (string) $exceeds->getContent());

        $badMode = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload([
            'billing_mode' => 'hourly_only',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f68-bad-mode',
        ]));
        $this->assertSame(400, $badMode->getStatusCode());
        $this->assertStringContainsString('INVALID_BILLING_MODE', (string) $badMode->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_list_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f68-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/retainer-burndown?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/retainer-burndown/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/retainer-burndown/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/retainer-burndown/' . $id, $this->validPayload([
            'expected_version' => 1,
            'prior_drawn_cents' => 700000,
            'current_draw_cents' => 150000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame('scope_creep_80pct_alert', $updated['data']['status']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/retainer-burndown/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/retainer-burndown/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_logs_burn_without_dispatching_alert(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload([
            'prior_drawn_cents' => 700000,
            'current_draw_cents' => 200000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f68-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_burn_logged_only', $body['data']['status']);
        $this->assertTrue($body['data']['result']['scope_creep_alert_triggered']);
        $this->assertFalse($body['data']['result']['client_alert_dispatched']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/retainer-burndown', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
    }
}
