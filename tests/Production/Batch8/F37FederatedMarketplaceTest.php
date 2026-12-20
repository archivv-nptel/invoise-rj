<?php

declare(strict_types=1);

namespace Tests\Production\Batch8;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Controllers\F37FederatedMarketplaceController;
use App\Production\Batch8\Repositories\F37FederatedMarketplaceRepository;
use App\Production\Batch8\Services\F37FederatedMarketplaceService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F37FederatedMarketplaceTest extends TestCase
{
    private Capsule $capsule;
    private F37FederatedMarketplaceController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f37_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f37_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f37_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch8-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('f', 32)));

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
            'id' => 'key_f37_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f37_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f37_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F37FederatedMarketplaceService(new F37FederatedMarketplaceRepository(), $this->resilience);
        $this->controller = new F37FederatedMarketplaceController(new InvoiseAuthGuard(), $service);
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
            'partner_org_id' => 'partner-acme-corp-01',
            'offered_protocols' => ['legacy.v0', 'fed.v1', 'oidc-fed.v1'],
            'share_scopes' => ['invoice.summary.read', 'payment.status.read'],
            'ttl_seconds' => 3600,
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

    public function test_execute_negotiates_protocol_mints_hmac_grant_and_meets_sla(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f37-001',
        ];
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload(), $headers));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('federated', $body['data']['status']);
        $this->assertSame(F37FederatedMarketplaceService::EVENT_TYPE, $body['event']['type']);

        $handshake = $body['data']['result']['handshake'];
        $this->assertSame('active_mutual_grant', $handshake['mode']);
        $this->assertTrue($handshake['new_partner_session_minted']);
        $this->assertSame(['fed.v1', 'oidc-fed.v1'], $handshake['negotiated_protocols']);
        $this->assertSame('oidc-fed.v1', $handshake['selected_protocol']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $handshake['grant_token_hmac_sha256']);
        $this->assertNotEmpty($handshake['grant_expires_at']);

        $sla = $body['data']['result']['sla'];
        $this->assertSame(50, $sla['target_negotiation_ms']);
        $this->assertTrue($sla['sla_met']);
    }

    public function test_execute_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f37-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);

        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
        $this->assertSame(
            $body1['data']['result']['handshake']['grant_token_hmac_sha256'],
            $body2['data']['result']['handshake']['grant_token_hmac_sha256'],
        );
    }

    public function test_rejects_incompatible_protocol_and_forbidden_pii_scopes(): void
    {
        $protoRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload([
            'offered_protocols' => ['ftp.v1', 'proprietary.x'],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f37-proto',
        ]));
        $this->assertSame(400, $protoRes->getStatusCode());
        $this->assertStringContainsString('INCOMPATIBLE_PROTOCOL', (string) $protoRes->getContent());

        $piiRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload([
            'share_scopes' => ['invoice.summary.read', 'pii.full'],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f37-pii',
        ]));
        $this->assertSame(400, $piiRes->getStatusCode());
        $this->assertStringContainsString('FORBIDDEN_SHARE_SCOPE', (string) $piiRes->getContent());

        $credRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload([
            'share_scopes' => ['credentials.read'],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f37-cred',
        ]));
        $this->assertSame(400, $credRes->getStatusCode());
        $this->assertStringContainsString('FORBIDDEN_SHARE_SCOPE', (string) $credRes->getContent());
    }

    public function test_optimistic_locking_conflict_and_valid_update(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f37-lock',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/federated-marketplace/' . $id, $this->validPayload([
            'expected_version' => 5,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('VERSION_CONFLICT', (string) $staleRes->getContent());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/federated-marketplace/' . $id, $this->validPayload([
            'expected_version' => 1,
            'offered_protocols' => ['fed.v2'],
            'share_scopes' => ['tax.certificate.read', 'usage.aggregate.read'],
            'ttl_seconds' => 7200,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame('fed.v2', $updated['data']['result']['handshake']['selected_protocol']);
    }

    public function test_cross_tenant_idor_and_delete_preserves_quota_ledger_without_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f37-idor',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/federated-marketplace/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/federated-marketplace?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/federated-marketplace/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/federated-marketplace/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/federated-marketplace', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f37-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_cached_grant', $body['data']['status']);
        $this->assertSame('read_only_cached_grant', $body['data']['result']['handshake']['mode']);
        $this->assertFalse($body['data']['result']['handshake']['new_partner_session_minted']);
    }
}
