<?php

declare(strict_types=1);

namespace Tests\Production\Batch7;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch7\Controllers\F35AutonomousAgentController;
use App\Production\Batch7\Repositories\F35AutonomousAgentRepository;
use App\Production\Batch7\Services\F35AutonomousAgentService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F35AutonomousAgentTest extends TestCase
{
    private Capsule $capsule;
    private F35AutonomousAgentController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f35_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f35_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f35_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch7-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('k', 32)));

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
            'id' => 'key_f35_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f35_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f35_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F35AutonomousAgentService(new F35AutonomousAgentRepository(), $this->resilience);
        $this->controller = new F35AutonomousAgentController(new InvoiseAuthGuard(), $service);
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
            'objective' => 'Reconcile overdue Q4 invoices and draft AR summary reminders',
            'max_steps' => 5,
            'token_budget' => 4000,
            'steps' => [
                [
                    'step_id' => 'step_summary',
                    'tool' => 'summarize_ar',
                    'estimated_tokens' => 400,
                    'depends_on' => ['step_reconcile', 'step_remind'],
                ],
                [
                    'step_id' => 'step_query',
                    'tool' => 'query_invoices',
                    'estimated_tokens' => 500,
                    'depends_on' => [],
                ],
                [
                    'step_id' => 'step_tax',
                    'tool' => 'calculate_tax',
                    'estimated_tokens' => 300,
                    'depends_on' => ['step_query'],
                ],
                [
                    'step_id' => 'step_reconcile',
                    'tool' => 'reconcile_ledger',
                    'estimated_tokens' => 450,
                    'depends_on' => ['step_tax'],
                ],
                [
                    'step_id' => 'step_remind',
                    'tool' => 'draft_reminder',
                    'estimated_tokens' => 350,
                    'depends_on' => ['step_tax'],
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

    public function test_execute_runs_topological_react_plan_scores_reward_and_meets_sla(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-happy-001',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('completed', $body['data']['status']);
        $this->assertSame(F35AutonomousAgentService::EVENT_TYPE, $body['event']['type']);

        $result = $body['data']['result'];
        $this->assertSame(5, $result['tools_executed']);
        $this->assertSame(2000, $result['tokens_used']);
        $this->assertSame(
            ['step_query', 'step_tax', 'step_reconcile', 'step_remind', 'step_summary'],
            $result['execution_order'],
        );
        $this->assertSame(0.85, $result['reward_score']);
        $this->assertSame(64, strlen((string) $result['plan_digest_sha256']));
        $this->assertTrue($result['sla_met']);
        $this->assertTrue($result['sla']['sla_met']);
    }

    public function test_execute_replays_idempotently_with_200(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-replay-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);

        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_dag_cycle_and_unknown_dependency(): void
    {
        $cycleRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload([
            'max_steps' => 3,
            'steps' => [
                ['step_id' => 'a', 'tool' => 'query_invoices', 'estimated_tokens' => 100, 'depends_on' => ['c']],
                ['step_id' => 'b', 'tool' => 'calculate_tax', 'estimated_tokens' => 100, 'depends_on' => ['a']],
                ['step_id' => 'c', 'tool' => 'summarize_ar', 'estimated_tokens' => 100, 'depends_on' => ['b']],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-cycle',
        ]));
        $this->assertSame(400, $cycleRes->getStatusCode());
        $this->assertStringContainsString('GRAPH_CYCLE_DETECTED', (string) $cycleRes->getContent());

        $unknownDepRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload([
            'max_steps' => 2,
            'steps' => [
                ['step_id' => 'a', 'tool' => 'query_invoices', 'estimated_tokens' => 100, 'depends_on' => ['ghost_step']],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-unknown-dep',
        ]));
        $this->assertSame(400, $unknownDepRes->getStatusCode());
        $this->assertStringContainsString('UNKNOWN_DEPENDENCY', (string) $unknownDepRes->getContent());
    }

    public function test_rejects_unauthorized_tool_and_budget_or_step_overflow(): void
    {
        $shellRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload([
            'max_steps' => 2,
            'steps' => [
                ['step_id' => 'bad', 'tool' => 'shell_exec', 'estimated_tokens' => 100, 'depends_on' => []],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-shell',
        ]));
        $this->assertSame(400, $shellRes->getStatusCode());
        $this->assertStringContainsString('TOOL_NOT_ALLOWLISTED', (string) $shellRes->getContent());

        $dropDbRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload([
            'max_steps' => 2,
            'steps' => [
                ['step_id' => 'bad2', 'tool' => 'drop_db', 'estimated_tokens' => 100, 'depends_on' => []],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-dropdb',
        ]));
        $this->assertSame(400, $dropDbRes->getStatusCode());
        $this->assertStringContainsString('TOOL_NOT_ALLOWLISTED', (string) $dropDbRes->getContent());

        $budgetRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload([
            'token_budget' => 500,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-budget',
        ]));
        $this->assertSame(400, $budgetRes->getStatusCode());
        $this->assertStringContainsString('TOKEN_BUDGET_EXCEEDED', (string) $budgetRes->getContent());

        $maxStepsRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload([
            'max_steps' => 2,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-maxsteps',
        ]));
        $this->assertSame(400, $maxStepsRes->getStatusCode());
        $this->assertStringContainsString('MAX_STEPS_EXCEEDED', (string) $maxStepsRes->getContent());
    }

    public function test_optimistic_locking_conflict_update_and_cross_tenant_idor(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-crud-001',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/autonomous-agent-v2?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/autonomous-agent-v2/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/autonomous-agent-v2/' . $id, $this->validPayload([
            'expected_version' => 42,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('VERSION_CONFLICT', (string) $staleRes->getContent());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/autonomous-agent-v2/' . $id, $this->validPayload([
            'expected_version' => 1,
            'objective' => 'Updated Q4 AR reconciliation objective',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
    }

    public function test_delete_soft_deletes_without_quota_refund_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-delete-001',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/autonomous-agent-v2/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $delRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDelShow = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/autonomous-agent-v2/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelShow->getStatusCode());

        $afterDelUpdate = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/autonomous-agent-v2/' . $id, $this->validPayload([
            'expected_version' => 1,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelUpdate->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/autonomous-agent-v2', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f35-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_plan_only', $body['data']['status']);
        $this->assertSame(0, $body['data']['result']['tools_executed']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
        $this->assertSame('read_only_plan_preview', $body['data']['result']['mode']);
    }
}
