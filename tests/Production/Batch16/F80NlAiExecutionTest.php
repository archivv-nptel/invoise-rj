<?php

declare(strict_types=1);

namespace Tests\Production\Batch16;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Controllers\F80NlAiExecutionController;
use App\Production\Batch16\Repositories\F80NlAiExecutionRepository;
use App\Production\Batch16\Services\F80NlAiExecutionService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F80NlAiExecutionTest extends TestCase
{
    private Capsule $capsule;
    private F80NlAiExecutionController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f80_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f80_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f80_viewer_key_0003';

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
            'id' => 'key_f80_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f80_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f80_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F80NlAiExecutionService(new F80NlAiExecutionRepository(), $this->resilience);
        $this->controller = new F80NlAiExecutionController(new InvoiseAuthGuard(), $service);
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
            'execution_id' => 'nl_exec_001',
            'mcp_action' => 'draft_invoice_or_quote',
            'subtotal_cents' => 200000,
            'tax_rate_bps' => 1800,
            'auto_wire_payout_requested' => false,
            'hitl_dual_approved' => false,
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

    public function test_execute_autonomous_action_with_deterministic_tax_math_and_replay(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-exec',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('autonomous_action_executed', $body1['data']['status']);
        $this->assertTrue($body1['data']['result']['executed']);
        $this->assertFalse($body1['data']['result']['hitl_approval_required']);
        $this->assertTrue($body1['data']['result']['deterministic_tax_math']);
        $this->assertTrue($body1['data']['result']['no_auto_wire_payout']);
        $this->assertSame(5000, $body1['data']['result']['dual_approval_above_usd']);
        $this->assertSame(36000, $body1['data']['result']['tax_cents']);
        $this->assertSame(236000, $body1['data']['result']['total_cents']);
        $this->assertSame(64, strlen((string) $body1['data']['result']['execution_sha256']));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_hitl_dual_approval_gate_above_5000_dollars(): void
    {
        $unapprovedRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'execution_id' => 'nl_exec_high_unapproved',
            'mcp_action' => 'trigger_dunning_sequence',
            'subtotal_cents' => 500000,
            'tax_rate_bps' => 1000,
            'hitl_dual_approved' => false,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-hitl-req',
        ]));
        $this->assertSame(201, $unapprovedRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unapprovedRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $unapproved */
        $unapproved = json_decode((string) $unapprovedRes->getContent(), true);
        $this->assertSame(50000, $unapproved['data']['result']['tax_cents']);
        $this->assertSame(550000, $unapproved['data']['result']['total_cents']);
        $this->assertFalse($unapproved['data']['result']['executed']);
        $this->assertTrue($unapproved['data']['result']['hitl_approval_required']);
        $this->assertSame('hitl_approval_required', $unapproved['data']['status']);

        $approvedRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'execution_id' => 'nl_exec_high_approved',
            'mcp_action' => 'generate_tax_audit_pack',
            'subtotal_cents' => 500000,
            'tax_rate_bps' => 1000,
            'hitl_dual_approved' => true,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-hitl-ok',
        ]));
        $this->assertSame(201, $approvedRes->getStatusCode());
        /** @var array<string, mixed> $approved */
        $approved = json_decode((string) $approvedRes->getContent(), true);
        $this->assertTrue($approved['data']['result']['executed']);
        $this->assertFalse($approved['data']['result']['hitl_approval_required']);
        $this->assertSame('autonomous_action_executed', $approved['data']['status']);
    }

    public function test_rejects_auto_wire_payout_requested_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'auto_wire_payout_requested' => true,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-autowire',
        ]));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        $this->assertStringContainsString('AUTO_WIRE_PAYOUT_FORBIDDEN', (string) $res->getContent());
    }

    public function test_rejects_invalid_mcp_action_and_tax_rate_bounds_with_400(): void
    {
        $badAction = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'mcp_action' => 'send_wire_transfer',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-bad-action',
        ]));
        $this->assertSame(400, $badAction->getStatusCode());
        $this->assertStringContainsString('INVALID_AI_EXECUTION_INPUT', (string) $badAction->getContent());

        $badTax = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'tax_rate_bps' => 5001,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-bad-tax',
        ]));
        $this->assertSame(400, $badTax->getStatusCode());
        $this->assertStringContainsString('INVALID_AI_EXECUTION_INPUT', (string) $badTax->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'subtotal_cents' => 600000,
            'tax_rate_bps' => 0,
            'hitl_dual_approved' => false,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-crud',
        ]));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/nl-ai-execution/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorRes->headers->get('Cache-Control'));

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/nl-ai-execution/' . $id, $this->validPayload([
            'expected_version' => 9,
            'subtotal_cents' => 600000,
            'tax_rate_bps' => 0,
            'hitl_dual_approved' => true,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/nl-ai-execution/' . $id, $this->validPayload([
            'expected_version' => 1,
            'mcp_action' => 'validate_peppol_ubl',
            'subtotal_cents' => 600000,
            'tax_rate_bps' => 0,
            'hitl_dual_approved' => true,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updBody */
        $updBody = json_decode((string) $updRes->getContent(), true);
        $this->assertSame('autonomous_action_executed', $updBody['data']['status']);
        $this->assertTrue($updBody['data']['result']['executed']);
        $this->assertSame(2, $updBody['data']['version']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/nl-ai-execution/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/nl-ai-execution/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_produces_deterministic_draft_only(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'mcp_action' => 'reconcile_yodlee_feeds',
            'subtotal_cents' => 100000,
            'tax_rate_bps' => 500,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
        $this->assertFalse($body['data']['result']['executed']);
        $this->assertSame('degraded_deterministic_draft_only', $body['data']['status']);
        $this->assertSame(5000, $body['data']['result']['tax_cents']);
        $this->assertSame(105000, $body['data']['result']['total_cents']);
    }

    public function test_auth_guard_fail_closed_and_tenant_scoped_list(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'execution_id' => 'nl_exec_list_a',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f80-list-a',
        ]));
        $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/nl-ai-execution', $this->validPayload([
            'execution_id' => 'nl_exec_list_b',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenB,
            'Idempotency-Key' => 'idem-f80-list-b',
        ]));

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/nl-ai-execution?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);
        $this->assertSame('nl_exec_list_a', $listBody['data'][0]['payload']['execution_id']);
    }
}
