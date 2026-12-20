<?php

declare(strict_types=1);

namespace Tests\Production\Batch11;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch11\Controllers\F52MultiPspOrchestratorController;
use App\Production\Batch11\Repositories\F52MultiPspOrchestratorRepository;
use App\Production\Batch11\Services\F52MultiPspOrchestratorService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F52MultiPspOrchestratorTest extends TestCase
{
    private Capsule $capsule;
    private F52MultiPspOrchestratorController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f52_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f52_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f52_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch11-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('p', 32)));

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
        $batch11Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001101_create_prod_batch11_tables.php';
        $batch11Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f52_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f52_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f52_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F52MultiPspOrchestratorService(new F52MultiPspOrchestratorRepository(), $this->resilience);
        $this->controller = new F52MultiPspOrchestratorController(new InvoiseAuthGuard(), $service);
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
            'payment_intent_id' => 'pi_live_f52_001',
            'currency' => 'USD',
            'amount_cents' => 100000,
            'network_token_id' => 'ntok_vault_9f8e7d6c5b4a',
            'psps' => [
                ['psp' => 'psp_zeta', 'healthy' => true, 'auth_rate_bps' => 9450, 'fee_bps' => 290, 'supported_currencies' => ['USD', 'EUR']],
                ['psp' => 'psp_down', 'healthy' => false, 'auth_rate_bps' => 9990, 'fee_bps' => 100, 'supported_currencies' => ['USD']],
                ['psp' => 'psp_beta', 'healthy' => true, 'auth_rate_bps' => 9820, 'fee_bps' => 240, 'supported_currencies' => ['USD', 'GBP']],
                ['psp' => 'psp_alpha', 'healthy' => true, 'auth_rate_bps' => 9820, 'fee_bps' => 240, 'supported_currencies' => ['USD']],
                ['psp' => 'psp_inr_only', 'healthy' => true, 'auth_rate_bps' => 9950, 'fee_bps' => 150, 'supported_currencies' => ['INR']],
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

    public function test_execute_selects_highest_auth_rate_healthy_psp_with_zero_take_rate_savings(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/multi-psp-orchestrator', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f52-001',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('routed', $body['data']['status']);
        $this->assertSame('psp_alpha', $body['data']['result']['selected_psp']);
        $this->assertSame(['psp_alpha', 'psp_beta', 'psp_zeta'], $body['data']['result']['failover_chain']);
        $this->assertSame(0, $body['data']['result']['platform_take_rate_bps']);
        // 100000 * 240 / 10000 = 2400
        $this->assertSame(2400, $body['data']['result']['psp_fee_cents']);
        // 100000 * 70 / 10000 = 700 (vs Stripe 0.7% Billing tax)
        $this->assertSame(700, $body['data']['result']['take_rate_savings_cents']);
        $this->assertSame(64, strlen((string) $body['data']['result']['routing_sha256']));
    }

    public function test_execute_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f52-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/multi-psp-orchestrator', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/multi-psp-orchestrator', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_pci_raw_card_data_with_400(): void
    {
        foreach (['card_number' => '4111111111111111', 'pan' => '4111111111111111', 'cvv' => '123', 'cvc' => '456'] as $field => $value) {
            $res = $this->controller->execute($this->makeRequest(
                'POST',
                '/api/v2/invoise_rj/multi-psp-orchestrator',
                $this->validPayload([$field => $value]),
                [
                    'Authorization' => 'Bearer ' . $this->tokenA,
                    'Idempotency-Key' => 'idem-f52-pci-' . $field,
                ],
            ));
            $this->assertSame(400, $res->getStatusCode());
            $this->assertStringContainsString('PCI_RAW_CARD_DATA_FORBIDDEN', (string) $res->getContent());
        }
    }

    public function test_rejects_when_no_healthy_psp_supports_currency(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/multi-psp-orchestrator',
            $this->validPayload([
                'psps' => [
                    ['psp' => 'psp_down', 'healthy' => false, 'auth_rate_bps' => 9900, 'fee_bps' => 200, 'supported_currencies' => ['USD']],
                    ['psp' => 'psp_eur_only', 'healthy' => true, 'auth_rate_bps' => 9900, 'fee_bps' => 200, 'supported_currencies' => ['EUR']],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f52-no-psp',
            ],
        ));

        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('NO_HEALTHY_PSP_AVAILABLE', (string) $res->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/multi-psp-orchestrator', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f52-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/multi-psp-orchestrator/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/multi-psp-orchestrator/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/multi-psp-orchestrator/' . $id, $this->validPayload([
            'expected_version' => 1,
            'amount_cents' => 200000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(1400, $updated['data']['result']['take_rate_savings_cents']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/multi-psp-orchestrator/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDelGet = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/multi-psp-orchestrator/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelGet->getStatusCode());

        $afterDelPut = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/multi-psp-orchestrator/' . $id, $this->validPayload([
            'expected_version' => 2,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelPut->getStatusCode());
    }

    public function test_degraded_fallback_routes_to_first_healthy_primary_only(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/multi-psp-orchestrator', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f52-degraded',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_primary_only', $body['data']['status']);
        $this->assertSame('psp_zeta', $body['data']['result']['selected_psp']);
        $this->assertSame(['psp_zeta'], $body['data']['result']['failover_chain']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/multi-psp-orchestrator', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/multi-psp-orchestrator', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
