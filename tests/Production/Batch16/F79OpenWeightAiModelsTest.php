<?php

declare(strict_types=1);

namespace Tests\Production\Batch16;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Controllers\F79OpenWeightAiModelsController;
use App\Production\Batch16\Repositories\F79OpenWeightAiModelsRepository;
use App\Production\Batch16\Services\F79OpenWeightAiModelsService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F79OpenWeightAiModelsTest extends TestCase
{
    private Capsule $capsule;
    private F79OpenWeightAiModelsController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f79_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f79_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f79_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch16-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('t', 32)));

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
            'id' => 'key_f79_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f79_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f79_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F79OpenWeightAiModelsService(new F79OpenWeightAiModelsRepository(), $this->resilience);
        $this->controller = new F79OpenWeightAiModelsController(new InvoiseAuthGuard(), $service);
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
            'deployment_id' => 'dep_qwen3_prod_001',
            'model_id' => 'granite-docling-v2-2b',
            'gpu_tier' => 'budget_l4',
            'monthly_invoice_volume' => 10000,
            'qwen3_guard_enabled' => true,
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

    public function test_approves_commercial_safe_model_with_unit_economics_and_idempotent_replay(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f79-approve',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('commercial_model_stack_approved', $body1['data']['status']);
        $this->assertTrue($body1['data']['result']['commercial_safe']);
        $this->assertSame('Apache-2.0', $body1['data']['result']['weight_license']);
        $this->assertSame(150, $body1['data']['result']['estimated_monthly_cost_cents']);
        $this->assertSame(20000, $body1['data']['result']['proprietary_baseline_cents']);
        $this->assertSame(9925, $body1['data']['result']['gross_margin_bps']);
        $this->assertFalse($body1['data']['degraded_fallback_used']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_quarantined_non_commercial_models_with_400(): void
    {
        $quarantined = ['tabpfn-2.5', 'tabpfn-3.0', 'tabpfn-3.5', 'timesfm-3.0', 'moirai-2.0'];

        foreach ($quarantined as $modelId) {
            $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload([
                'model_id' => $modelId,
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f79-quar-' . $modelId,
            ]));
            $this->assertSame(400, $res->getStatusCode());
            $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
            $this->assertStringContainsString('QUARANTINED_NON_COMMERCIAL_MODEL', (string) $res->getContent());
        }
    }

    public function test_rejects_unknown_model_id_and_missing_qwen3_guard_with_400(): void
    {
        $unknownRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload([
            'model_id' => 'mystery-llm-99b',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f79-unknown',
        ]));
        $this->assertSame(400, $unknownRes->getStatusCode());
        $this->assertStringContainsString('UNKNOWN_MODEL_ID', (string) $unknownRes->getContent());

        $noGuardRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload([
            'qwen3_guard_enabled' => false,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f79-noguard',
        ]));
        $this->assertSame(400, $noGuardRes->getStatusCode());
        $this->assertStringContainsString('QWEN3_GUARD_REQUIRED', (string) $noGuardRes->getContent());
    }

    public function test_optimistic_locking_and_gpu_tier_cost_recalculation(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f79-update',
        ]));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/open-weight-ai-models/' . $id, $this->validPayload([
            'expected_version' => 9,
            'gpu_tier' => 'enterprise_l40s',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $staleRes->headers->get('Cache-Control'));

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/open-weight-ai-models/' . $id, $this->validPayload([
            'expected_version' => 1,
            'model_id' => 'lightgbm',
            'gpu_tier' => 'enterprise_l40s',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updBody */
        $updBody = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updBody['data']['version']);
        $this->assertSame('MIT', $updBody['data']['result']['weight_license']);
        $this->assertSame(350, $updBody['data']['result']['estimated_monthly_cost_cents']);
        $this->assertSame(9825, $updBody['data']['result']['gross_margin_bps']);
    }

    public function test_cross_tenant_idor_and_delete_preserves_quota_ledger_without_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f79-idor',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/open-weight-ai-models/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/open-weight-ai-models', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/open-weight-ai-models/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/open-weight-ai-models/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_cpu_only_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/open-weight-ai-models', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f79-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_cpu_only_stack', $body['data']['status']);
        $this->assertSame(['chronos-2', 'lightgbm'], $body['data']['result']['selected_models']);
        $this->assertSame('cpu_only', $body['data']['result']['execution_mode']);
    }
}
