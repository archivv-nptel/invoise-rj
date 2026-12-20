<?php

declare(strict_types=1);

namespace Tests\Production\Batch13;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch13\Controllers\F64PlanMigrationController;
use App\Production\Batch13\Repositories\F64PlanMigrationRepository;
use App\Production\Batch13\Services\F64PlanMigrationService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F64PlanMigrationTest extends TestCase
{
    private Capsule $capsule;
    private F64PlanMigrationController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f64_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f64_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f64_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch13-test-signing-secret-0123456789abcdef');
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
        $batch13Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001301_create_prod_batch13_tables.php';
        $batch13Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f64_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f64_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f64_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F64PlanMigrationService(new F64PlanMigrationRepository(), $this->resilience);
        $this->controller = new F64PlanMigrationController(new InvoiseAuthGuard(), $service);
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
            'migration_id' => 'mig_pro_2027_q1',
            'legacy_plan_id' => 'plan_pro_v1',
            'target_plan_id' => 'plan_pro_v2',
            'currency' => 'USD',
            'legacy_price_cents' => 2900,
            'new_price_cents' => 3900,
            'cohort_size' => 50000,
            'wave_batch_size' => 2500,
            'notice_lead_days' => 30,
            'grandfather_cohort' => false,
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

    public function test_execute_50k_cohort_plans_waves_schedules_preview_email_and_computes_mrr_lift(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plan-migration',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f64-50k',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('migration_waves_scheduled', $body['data']['status']);
        $this->assertFalse($body['data']['degraded_fallback_used']);
        $this->assertSame(20, $body['data']['result']['wave_count']);
        $this->assertSame(3900, $body['data']['result']['effective_new_price_cents']);
        $this->assertSame(1000, $body['data']['result']['monthly_arpu_delta_cents']);
        $this->assertSame(50_000_000, $body['data']['result']['total_monthly_mrr_lift_cents']);
        $this->assertTrue($body['data']['result']['preview_email_scheduled']);
        $this->assertTrue($body['data']['result']['live_waves_scheduled']);
        $this->assertSame(250, $body['data']['result']['estimated_duration_seconds']);
        $this->assertTrue($body['data']['result']['sla']['sla_met']);
        $this->assertSame(64, strlen((string) $body['data']['result']['migration_plan_sha256']));
        $this->assertSame(F64PlanMigrationService::EVENT_TYPE, $body['event']['type']);
    }

    public function test_grandfathered_cohort_has_zero_arpu_delta_and_no_preview_email(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plan-migration',
            $this->validPayload([
                'notice_lead_days' => 5,
                'grandfather_cohort' => true,
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f64-grandfathered',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('cohort_grandfathered', $body['data']['status']);
        $this->assertSame(2900, $body['data']['result']['effective_new_price_cents']);
        $this->assertSame(0, $body['data']['result']['monthly_arpu_delta_cents']);
        $this->assertSame(0, $body['data']['result']['total_monthly_mrr_lift_cents']);
        $this->assertFalse($body['data']['result']['preview_email_scheduled']);
    }

    public function test_rejects_non_grandfathered_price_hike_under_30_days_notice_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plan-migration',
            $this->validPayload([
                'notice_lead_days' => 29,
                'grandfather_cohort' => false,
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f64-violation',
            ],
        ));

        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        $this->assertStringContainsString('ADVANCE_NOTICE_COMPLIANCE_VIOLATION', (string) $res->getContent());
    }

    public function test_idempotent_replay_returns_200_with_same_record_id(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f64-replay',
        ];

        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/plan-migration', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/plan-migration', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_optimistic_locking_409_list_and_cross_tenant_idor_404(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plan-migration',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f64-crud',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/plan-migration?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $listed */
        $listed = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listed['count']);

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/plan-migration/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/plan-migration/' . $id,
            $this->validPayload(['expected_version' => 7]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/plan-migration/' . $id,
            $this->validPayload([
                'expected_version' => 1,
                'grandfather_cohort' => true,
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame('cohort_grandfathered', $updated['data']['status']);
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plan-migration',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f64-del',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();

        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/plan-migration/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $deleted */
        $deleted = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($deleted['data']['deleted']);
        $this->assertFalse($deleted['data']['quota_refunded']);

        $this->assertSame(
            $ledgerBefore,
            $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count(),
        );

        $afterDelShow = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/plan-migration/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelShow->getStatusCode());

        $afterDelUpdate = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/plan-migration/' . $id,
            $this->validPayload(['expected_version' => 1]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDelUpdate->getStatusCode());
    }

    public function test_degraded_fallback_generates_dry_run_preview_without_live_waves(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);

        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plan-migration',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f64-degraded',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_dry_run_preview', $body['data']['status']);
        $this->assertFalse($body['data']['result']['live_waves_scheduled']);
        $this->assertFalse($body['data']['result']['preview_email_scheduled']);
        $this->assertSame(20, $body['data']['result']['wave_count']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/plan-migration',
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
            '/api/v2/invoise_rj/plan-migration',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->viewerToken,
            ],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
