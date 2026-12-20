<?php

declare(strict_types=1);

namespace Tests\Production\Batch12;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Controllers\F56QuoteToCashController;
use App\Production\Batch12\Repositories\F56QuoteToCashRepository;
use App\Production\Batch12\Services\F56QuoteToCashService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F56QuoteToCashTest extends TestCase
{
    private Capsule $capsule;
    private F56QuoteToCashController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f56_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f56_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f56_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch12-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('q', 32)));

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
        $batch12Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001201_create_prod_batch12_tables.php';
        $batch12Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f56_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f56_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f56_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F56QuoteToCashService(new F56QuoteToCashRepository(), $this->resilience);
        $this->controller = new F56QuoteToCashController(new InvoiseAuthGuard(), $service);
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
            'quote_id' => 'qt_ent_01',
            'quote_version' => 2,
            'signed_quote_version' => 2,
            'r33_envelope_id' => 'env_r33_100',
            'signer_email' => 'cfo@acme.example',
            'signed_at' => 1766100000,
            'currency' => 'USD',
            'discount_bps' => 1000,
            'line_items' => [
                ['sku' => 'seat-ent', 'quantity' => 50, 'unit_price_cents' => 4000],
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

    public function test_execute_provisions_subscription_with_pdfa_digest_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f56-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/quote-to-cash', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('subscription_provisioned', $body1['data']['status']);
        $this->assertSame(200000, $body1['data']['result']['gross_total_cents']);
        $this->assertSame(20000, $body1['data']['result']['discount_cents']);
        $this->assertSame(180000, $body1['data']['result']['net_total_cents']);
        $this->assertNotEmpty($body1['data']['result']['auto_subscription_id']);
        $this->assertSame(64, strlen((string) $body1['data']['result']['pdfa_archive_sha256']));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/quote-to-cash', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_redline_version_mismatch_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/quote-to-cash', $this->validPayload([
            'quote_version' => 3,
            'signed_quote_version' => 2,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f56-mismatch',
        ]));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('QUOTE_VERSION_REDLINE_MISMATCH', (string) $res->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/quote-to-cash', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f56-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/quote-to-cash/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/quote-to-cash/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/quote-to-cash/' . $id, $this->validPayload([
            'expected_version' => 1,
            'discount_bps' => 500,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/quote-to-cash/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/quote-to-cash/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/quote-to-cash', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/quote-to-cash', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/quote-to-cash', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f56-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_archived_pending_sub', $body['data']['status']);
        $this->assertNull($body['data']['result']['auto_subscription_id']);
    }
}
