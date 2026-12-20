<?php

declare(strict_types=1);

namespace Tests\Production\Batch7;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch7\Controllers\F32PluginRuntimeController;
use App\Production\Batch7\Repositories\F32PluginRuntimeRepository;
use App\Production\Batch7\Services\F32PluginRuntimeService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F32PluginRuntimeTest extends TestCase
{
    private Capsule $capsule;
    private F32PluginRuntimeController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f32_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f32_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f32_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch7-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('p', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $app = new \Illuminate\Foundation\Application();
        $app->instance('db', $this->capsule->getDatabaseManager());
        $app->instance('db.schema', $this->capsule->schema());
        Facade::setFacadeApplication($app);
        Facade::clearResolvedInstances();

        $apiKeysMigration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000001_create_invoise_api_keys_table.php';
        $apiKeysMigration->up();
        $batch1Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000101_create_prod_batch1_tables.php';
        $batch1Migration->up();
        $batch7Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000701_create_prod_batch7_tables.php';
        $batch7Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f32_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f32_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f32_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F32PluginRuntimeService(new F32PluginRuntimeRepository(), $this->resilience);
        $this->controller = new F32PluginRuntimeController(new InvoiseAuthGuard(), $service);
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
            'plugin_id' => 'tax-rounder-pro',
            'version' => '1.2.3',
            'hook_point' => 'invoice.before_finalize',
            'requested_capabilities' => ['invoice.read', 'invoice.transform'],
            'cpu_quota_ms' => 120,
            'memory_quota_mb' => 64,
            'bundle_sha256' => str_repeat('a1', 32),
            'hook_input' => ['invoice_id' => 'inv_1001', 'total_cents' => 42500],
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

    public function test_execute_runs_sandboxed_hook_stages_and_meets_cold_start_sla(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-happy',
            ],
        ));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('executed', $body['data']['status']);
        $this->assertTrue($body['data']['result']['sandbox']['isolated']);
        $this->assertFalse($body['data']['result']['hook_bypassed']);
        $this->assertSame(['invoice.read', 'invoice.transform'], $body['data']['result']['sandbox']['granted_capabilities']);
        $this->assertCount(3, $body['data']['result']['stages']);
        $this->assertSame('validate', $body['data']['result']['stages'][0]['stage']);
        $this->assertSame('transform', $body['data']['result']['stages'][1]['stage']);
        $this->assertSame('emit', $body['data']['result']['stages'][2]['stage']);
        $this->assertSame(64, strlen((string) $body['data']['result']['execution_digest']));
        $this->assertSame(20, $body['data']['result']['sla']['target_cold_start_ms']);
        $this->assertTrue($body['data']['result']['sla']['sla_met']);
        $this->assertSame(F32PluginRuntimeService::EVENT_TYPE, $body['event']['type']);
    }

    public function test_idempotent_replay_returns_200_with_same_record_and_digest(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f32-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/plugin-runtime', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/plugin-runtime', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
        $this->assertSame($body1['data']['result']['execution_digest'], $body2['data']['result']['execution_digest']);
    }

    public function test_rejects_forbidden_capabilities_and_quota_violations(): void
    {
        foreach (['fs.write', 'shell.exec', 'net.raw'] as $forbiddenCap) {
            $res = $this->controller->execute($this->makeRequest(
                'POST',
                '/api/v2/invoise_rj/plugin-runtime',
                $this->validPayload(['requested_capabilities' => ['invoice.read', $forbiddenCap]]),
                [
                    'Authorization' => 'Bearer ' . $this->tokenA,
                    'Idempotency-Key' => 'idem-f32-cap-' . str_replace('.', '-', $forbiddenCap),
                ],
            ));
            $this->assertSame(400, $res->getStatusCode());
            /** @var array<string, mixed> $body */
            $body = json_decode((string) $res->getContent(), true);
            $this->assertSame('FORBIDDEN_CAPABILITY', $body['error']['code']);
        }

        $cpuHigh = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(['cpu_quota_ms' => 501]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-cpu-high',
            ],
        ));
        $this->assertSame(400, $cpuHigh->getStatusCode());

        $memLow = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(['memory_quota_mb' => 4]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-mem-low',
            ],
        ));
        $this->assertSame(400, $memLow->getStatusCode());

        $badPlugin = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(['plugin_id' => 'INVALID_UPPERCASE!']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-bad-plugin',
            ],
        ));
        $this->assertSame(400, $badPlugin->getStatusCode());

        $badSha = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(['bundle_sha256' => 'not-a-sha256']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-bad-sha',
            ],
        ));
        $this->assertSame(400, $badSha->getStatusCode());
    }

    public function test_optimistic_locking_returns_409_on_stale_version(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-lock',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/plugin-runtime/' . $id,
            $this->validPayload(['expected_version' => 99]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        /** @var array<string, mixed> $staleBody */
        $staleBody = json_decode((string) $staleRes->getContent(), true);
        $this->assertSame('VERSION_CONFLICT', $staleBody['error']['code']);

        $okRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/plugin-runtime/' . $id,
            $this->validPayload(['expected_version' => 1, 'version' => '1.3.0']),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $okRes->getStatusCode());
        /** @var array<string, mixed> $okBody */
        $okBody = json_decode((string) $okRes->getContent(), true);
        $this->assertSame(2, $okBody['data']['version']);
    }

    public function test_cross_tenant_idor_returns_404_and_list_is_scoped(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-idor',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/plugin-runtime/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorShow->getStatusCode());

        $idorList = $this->controller->index($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/plugin-runtime',
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ));
        $this->assertSame(200, $idorList->getStatusCode());
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $idorList->getContent(), true);
        $this->assertSame(0, $listBody['count']);
    }

    public function test_delete_does_not_refund_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-delete',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();

        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            '/api/v2/invoise_rj/plugin-runtime/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $this->assertSame(
            $ledgerBefore,
            $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count(),
        );

        $afterDelShow = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/plugin-runtime/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDelShow->getStatusCode());

        $afterDelUpdate = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/plugin-runtime/' . $id,
            $this->validPayload(['expected_version' => 1]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDelUpdate->getStatusCode());
    }

    public function test_degraded_fallback_bypasses_hook_and_auth_guard_fails_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(),
            [
                'X-Tenant-Id' => 'tenant-alpha',
                'X-Actor-Roles' => 'admin',
            ],
        ));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plugin-runtime',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f32-degraded',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_bypassed', $body['data']['status']);
        $this->assertTrue($body['data']['result']['hook_bypassed']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
    }
}
