<?php

declare(strict_types=1);

namespace Tests\Production\Batch6;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Controllers\F26EmailEdgeController;
use App\Production\Batch6\Repositories\F26EmailEdgeRepository;
use App\Production\Batch6\Services\F26EmailEdgeService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F26EmailEdgeTest extends TestCase
{
    private Capsule $capsule;
    private F26EmailEdgeController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f26_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f26_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f26_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch6-test-signing-secret-0123456789abcdef');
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
        $batch6Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000601_create_prod_batch6_tables.php';
        $batch6Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f26_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f26_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f26_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F26EmailEdgeService(new F26EmailEdgeRepository(), $this->resilience);
        $this->controller = new F26EmailEdgeController(new InvoiseAuthGuard(), $service);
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
            'contract_version' => 'contracts.download.rpc.v1',
            'direction' => 'outbound',
            'from_email' => 'billing@acme.example.com',
            'to_email' => 'ap@customer.example.com',
            'subject' => 'Invoice #INV-2026-0042 Ready',
            'body_text' => 'Your monthly enterprise invoice is ready for review.',
            'dkim_selector' => 'invoise2026',
            'mta_sts_mode' => 'enforce',
            'thread_id' => 'thr_inv_2026_0042',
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

    public function test_execute_signs_dkim_enforces_mta_sts_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f26-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('enqueued', $body1['data']['status']);
        $this->assertSame('hmac-sha256', $body1['data']['result']['dkim']['algorithm']);
        $this->assertTrue($body1['data']['result']['mta_sts']['tls_required']);
        $this->assertTrue($body1['data']['result']['sla']['sla_met']);
        $this->assertSame(F26EmailEdgeService::EVENT_TYPE, $body1['event']['type']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_inbound_reply_pipe_verifies_hmac_token_and_rejects_forgery(): void
    {
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $validToken = F26EmailEdgeService::mintReplyToken('tenant-alpha', 'thr_reply_99', $secret);

        $badRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload([
            'direction' => 'inbound_reply',
            'thread_id' => 'thr_reply_99',
            'inbound_reply_token' => str_repeat('0', 64),
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f26-bad-reply',
        ]));
        $this->assertSame(403, $badRes->getStatusCode());

        $okRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload([
            'direction' => 'inbound_reply',
            'thread_id' => 'thr_reply_99',
            'inbound_reply_token' => $validToken,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f26-ok-reply',
        ]));
        $this->assertSame(201, $okRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $okRes->getContent(), true);
        $this->assertTrue($body['data']['result']['reply_token_verified']);
    }

    public function test_rejects_crlf_header_injection_and_invalid_mta_sts(): void
    {
        $crlfRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload([
            'subject' => "Invoice Ready\r\nBcc: attacker@evil.example",
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f26-crlf',
        ]));
        $this->assertSame(400, $crlfRes->getStatusCode());

        $stsRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload([
            'mta_sts_mode' => 'none',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f26-sts',
        ]));
        $this->assertSame(400, $stsRes->getStatusCode());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f26-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/email-edge/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/email-edge/' . $id, $this->validPayload([
            'expected_version' => 99,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/email-edge/' . $id, $this->validPayload([
            'expected_version' => 1,
            'subject' => 'Invoice #INV-2026-0042 Updated',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/email-edge/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/email-edge/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/email-edge', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f26-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_outbox_staged', $body['data']['status']);
        $this->assertTrue($body['data']['result']['outbox_staged']);
    }
}
