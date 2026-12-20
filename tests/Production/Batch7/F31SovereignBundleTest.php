<?php

declare(strict_types=1);

namespace Tests\Production\Batch7;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch7\Controllers\F31SovereignBundleController;
use App\Production\Batch7\Repositories\F31SovereignBundleRepository;
use App\Production\Batch7\Services\F31SovereignBundleService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F31SovereignBundleTest extends TestCase
{
    private Capsule $capsule;
    private F31SovereignBundleController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f31_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f31_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f31_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch7-test-signing-secret-0123456789abcdef');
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
        $batch7Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000701_create_prod_batch7_tables.php';
        $batch7Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f31_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f31_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f31_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F31SovereignBundleService(new F31SovereignBundleRepository(), $this->resilience);
        $this->controller = new F31SovereignBundleController(new InvoiseAuthGuard(), $service);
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
            'cluster_id' => 'gov-eu-west-01',
            'release_version' => '2.4.0',
            'helm_chart_version' => '1.12.0',
            'air_gap_enforced' => true,
            'egress_policy' => 'deny_all',
            'estimated_cold_boot_seconds' => 42,
            'images' => [
                [
                    'name' => 'invoise-rj/api',
                    'registry' => 'registry.sovereign.internal:5000',
                    'digest' => 'sha256:' . str_repeat('a', 64),
                ],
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

    public function test_execute_reconciles_sovereign_bundle_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f31-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('reconciled', $body1['data']['status']);
        $this->assertSame('applied', $body1['data']['result']['gitops_reconciliation']['mode']);
        $this->assertTrue($body1['data']['result']['sla']['sla_met']);
        $this->assertSame(F31SovereignBundleService::EVENT_TYPE, $body1['event']['type']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_mutable_latest_tag_external_registry_and_open_egress(): void
    {
        $latestRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload([
            'images' => [
                [
                    'name' => 'invoise-rj/api:latest',
                    'registry' => 'registry.sovereign.internal:5000',
                    'digest' => 'sha256:' . str_repeat('a', 64),
                ],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f31-latest',
        ]));
        $this->assertSame(400, $latestRes->getStatusCode());

        $extRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload([
            'images' => [
                [
                    'name' => 'invoise-rj/api',
                    'registry' => 'docker.io',
                    'digest' => 'sha256:' . str_repeat('a', 64),
                ],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f31-ext',
        ]));
        $this->assertSame(400, $extRes->getStatusCode());

        $egressRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload([
            'egress_policy' => 'allow_all',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f31-egress',
        ]));
        $this->assertSame(400, $egressRes->getStatusCode());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f31-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/sovereign-bundle/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/sovereign-bundle/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/sovereign-bundle/' . $id, $this->validPayload([
            'expected_version' => 1,
            'release_version' => '2.4.1',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/sovereign-bundle/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/sovereign-bundle/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/sovereign-bundle', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f31-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_dry_run', $body['data']['status']);
        $this->assertSame('dry_run_plan', $body['data']['result']['gitops_reconciliation']['mode']);
    }
}
