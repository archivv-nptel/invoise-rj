<?php

declare(strict_types=1);

namespace Tests\Production\Batch16;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Controllers\F77McpBillingServerController;
use App\Production\Batch16\Repositories\F77McpBillingServerRepository;
use App\Production\Batch16\Services\F77McpBillingServerService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F77McpBillingServerTest extends TestCase
{
    private Capsule $capsule;
    private F77McpBillingServerController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f77_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f77_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f77_viewer_key_0003';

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
            'id' => 'key_f77_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f77_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f77_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F77McpBillingServerService(new F77McpBillingServerRepository(), $this->resilience);
        $this->controller = new F77McpBillingServerController(new InvoiseAuthGuard(), $service);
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
            'request_id' => 'mcp_req_001',
            'agent_id' => 'agent_ar_copilot_01',
            'tool_name' => 'issue_credit_note',
            'granted_scopes' => ['r22:billing:read', 'r22:billing:write'],
            'requested_credit_cents' => 15000,
            'opa_credit_cap_cents' => 50000,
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

    public function test_execute_returns_governed_mcp_jsonrpc_envelope_and_idempotent_replay(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f77-exec-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('mcp_tool_executed', $body1['data']['status']);
        $this->assertSame('2.0', $body1['data']['result']['jsonrpc']);
        $this->assertSame('issue_credit_note', $body1['data']['result']['tool_name']);
        $this->assertTrue($body1['data']['result']['opa_policy_passed']);
        $this->assertSame(64, strlen((string) $body1['data']['result']['mcp_audit_sha256']));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_read_tool_accepts_read_scope_and_write_scope(): void
    {
        $resRead = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload([
            'request_id' => 'mcp_req_ar_01',
            'tool_name' => 'ar_aging_query',
            'granted_scopes' => ['r22:billing:read'],
            'requested_credit_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f77-read-scope',
        ]));
        $this->assertSame(201, $resRead->getStatusCode());
        /** @var array<string, mixed> $readBody */
        $readBody = json_decode((string) $resRead->getContent(), true);
        $this->assertSame('ar_aging_query', $readBody['data']['result']['tool_name']);
        $this->assertTrue($readBody['data']['result']['opa_policy_passed']);

        $resWrite = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload([
            'request_id' => 'mcp_req_sub_01',
            'tool_name' => 'subscription_status',
            'granted_scopes' => ['r22:billing:write'],
            'requested_credit_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f77-write-for-read',
        ]));
        $this->assertSame(201, $resWrite->getStatusCode());
    }

    public function test_rejects_opa_credit_cap_exceeded_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload([
            'requested_credit_cents' => 50001,
            'opa_credit_cap_cents' => 50000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f77-opa-exceed',
        ]));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        $this->assertStringContainsString('OPA_CREDIT_CAP_EXCEEDED', (string) $res->getContent());
    }

    public function test_rejects_missing_r22_scope_with_400(): void
    {
        $resCreditDenied = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload([
            'tool_name' => 'issue_credit_note',
            'granted_scopes' => ['r22:billing:read'],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f77-scope-write-denied',
        ]));
        $this->assertSame(400, $resCreditDenied->getStatusCode());
        $this->assertStringContainsString('MCP_SCOPE_DENIED', (string) $resCreditDenied->getContent());

        $resReadDenied = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload([
            'tool_name' => 'quote_preview',
            'granted_scopes' => ['r22:analytics:read'],
            'requested_credit_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f77-scope-read-denied',
        ]));
        $this->assertSame(400, $resReadDenied->getStatusCode());
        $this->assertStringContainsString('MCP_SCOPE_DENIED', (string) $resReadDenied->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f77-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/mcp-billing-server/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/mcp-billing-server?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/mcp-billing-server/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/mcp-billing-server/' . $id, $this->validPayload([
            'expected_version' => 1,
            'tool_name' => 'quote_preview',
            'requested_credit_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updBody */
        $updBody = json_decode((string) $updRes->getContent(), true);
        $this->assertSame('quote_preview', $updBody['data']['result']['tool_name']);
        $this->assertSame(2, $updBody['data']['version']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/mcp-billing-server/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/mcp-billing-server/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_returns_read_only_cached_ar_summary(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload([
            'tool_name' => 'ar_aging_query',
            'granted_scopes' => ['r22:billing:read'],
            'requested_credit_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f77-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_read_only_mcp', $body['data']['status']);
        $this->assertSame('2.0', $body['data']['result']['jsonrpc']);
        $this->assertSame('read_only_cached_ar_summary', $body['data']['result']['result']['mode']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/mcp-billing-server', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
