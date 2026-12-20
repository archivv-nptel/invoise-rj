<?php

declare(strict_types=1);

namespace Tests\Production\Batch8;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Controllers\F38StandaloneWebController;
use App\Production\Batch8\Repositories\F38StandaloneWebRepository;
use App\Production\Batch8\Services\F38StandaloneWebService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F38StandaloneWebTest extends TestCase
{
    private Capsule $capsule;
    private F38StandaloneWebController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f38_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f38_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f38_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch8-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('w', 32)));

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
        $batch8Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000801_create_prod_batch8_tables.php';
        $batch8Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f38_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f38_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f38_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F38StandaloneWebService(new F38StandaloneWebRepository(), $this->resilience);
        $this->controller = new F38StandaloneWebController(new InvoiseAuthGuard(), $service);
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
            'contract_version' => 'contracts.ui.webshell.npm.v1',
            'active_route' => '/cockpit',
            'auth_mode' => 'oidc',
            'wcag_contrast_ratio' => 7.2,
            'web_vitals' => [
                'lcp_ms' => 840,
                'cls' => 0.02,
                'inp_ms' => 48,
            ],
            'locale' => 'en-US',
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

    public function test_execute_bootstraps_standalone_shell_with_cwv_sla_and_digest(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-001',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('active_standalone_shell', $body['data']['status']);
        $this->assertFalse($body['data']['degraded_fallback_used']);
        $this->assertFalse($body['data']['result']['meridian_os_dependency']);
        $this->assertFalse($body['data']['result']['degraded_banner_active']);
        $this->assertTrue($body['data']['result']['web_vitals']['sla_met']);
        $this->assertSame('Cmd/Ctrl+K', $body['data']['result']['command_palette']['trigger']);
        $this->assertNotEmpty($body['data']['result']['onboarding_checklist']);
        $this->assertSame(64, strlen((string) $body['data']['result']['session_bootstrap_digest']));
        $this->assertSame(F38StandaloneWebService::EVENT_TYPE, $body['event']['type']);
    }

    public function test_rejects_wcag_contrast_violation_and_unknown_route(): void
    {
        $wcagRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload([
            'wcag_contrast_ratio' => 4.2,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-wcag',
        ]));
        $this->assertSame(400, $wcagRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $wcagRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $wcagBody */
        $wcagBody = json_decode((string) $wcagRes->getContent(), true);
        $this->assertSame('WCAG_CONTRAST_VIOLATION', $wcagBody['error']['code']);

        $routeRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload([
            'active_route' => '/admin/secret-shell',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-route',
        ]));
        $this->assertSame(400, $routeRes->getStatusCode());
        /** @var array<string, mixed> $routeBody */
        $routeBody = json_decode((string) $routeRes->getContent(), true);
        $this->assertSame('INVALID_WEB_ROUTE', $routeBody['error']['code']);

        $authModeRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload([
            'auth_mode' => 'basic_plaintext',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-authmode',
        ]));
        $this->assertSame(400, $authModeRes->getStatusCode());
    }

    public function test_idempotent_replay_returns_200_with_same_record(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_optimistic_locking_and_list_show_crud(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/standalone-web?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/standalone-web/' . $id, $this->validPayload([
            'expected_version' => 5,
            'active_route' => '/invoices',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/standalone-web/' . $id, $this->validPayload([
            'expected_version' => 1,
            'active_route' => '/invoices',
            'auth_mode' => 'passkeys',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updBody */
        $updBody = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updBody['data']['version']);
        $this->assertSame('/invoices', $updBody['data']['result']['active_route']);
    }

    public function test_cross_tenant_idor_returns_404(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-idor',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/standalone-web/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorShow->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorShow->headers->get('Cache-Control'));

        $idorDelete = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/standalone-web/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorDelete->getStatusCode());
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-del',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/standalone-web/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/standalone-web/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_banner_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/standalone-web', $this->validPayload([
            'web_vitals' => [
                'lcp_ms' => 1450,
                'cls' => 0.08,
                'inp_ms' => 130,
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f38-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['degraded_banner_active']);
        $this->assertSame('degraded_standalone_shell', $body['data']['status']);
        $this->assertSame('cached_local_snapshot', $body['data']['result']['standalone_independence']['feature_flags']['source']);
        $this->assertFalse($body['data']['result']['web_vitals']['sla_met']);
    }
}
